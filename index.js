// Trusta GitHub Action — scans repo and reports trust signals
const core = require('@actions/core');
const { readdir, readFile } = require('node:fs/promises');
const { join, relative } = require('node:path');

// --- Scanner rules (mirrors trusta-cli/src/scanner.ts) ---

const SECRET_PATTERNS = [
  {
    ruleId: 'hardcoded_stripe_secret_key',
    pattern: /\bsk_(live|test)_[a-zA-Z0-9]{24,}\b/g,
    severity: 'critical',
    fix: 'Move this Stripe secret key to an environment variable and never commit secret keys to source control.',
  },
  {
    ruleId: 'hardcoded_supabase_service_role_key',
    pattern: /\beyJ[a-zA-Z0-9+/]{50,}={0,2}\b/g,
    severity: 'critical',
    fix: 'Move this Supabase service role key to a server-only environment variable. Never use it in client-side code.',
  },
  {
    ruleId: 'hardcoded_openai_api_key',
    pattern: /\bsk-(?:proj-)?[a-zA-Z0-9]{32,}\b/g,
    severity: 'critical',
    fix: 'Move this OpenAI API key to an environment variable.',
  },
  {
    ruleId: 'hardcoded_anthropic_api_key',
    pattern: /\bsk-ant-[a-zA-Z0-9_-]{32,}\b/g,
    severity: 'critical',
    fix: 'Move this Anthropic API key to an environment variable.',
  },
  {
    ruleId: 'hardcoded_aws_secret_access_key',
    pattern: /(?:AWS_SECRET_ACCESS_KEY|aws_secret_access_key)\s*[=:]\s*["']?([a-zA-Z0-9/+]{40})["']?/g,
    severity: 'critical',
    fix: 'Remove this AWS secret access key from source code. Use IAM roles or environment variables instead.',
  },
  {
    ruleId: 'hardcoded_github_pat',
    pattern: /\bghp_[a-zA-Z0-9]{36}\b/g,
    severity: 'critical',
    fix: 'Remove this GitHub PAT from source code and rotate it immediately.',
  },
  {
    ruleId: 'hardcoded_jwt_secret',
    pattern: /(?:JWT_SECRET|jwt_secret|jwtSecret|JWT_SIGNING_SECRET|nextauth_secret|NEXTAUTH_SECRET)\s*[=:]\s*["']([^"']{8,})["']/g,
    severity: 'critical',
    fix: 'Move this JWT secret to an environment variable.',
  },
  {
    ruleId: 'hardcoded_db_connection_string',
    pattern: /(?:mongodb|postgres|postgresql|mysql|redis):\/\/[^:@\s"'`]+:[^@\s"'`]{4,}@[^/\s"'`]/g,
    severity: 'critical',
    fix: 'Move this database connection string to an environment variable.',
  },
  {
    ruleId: 'hardcoded_sendgrid_api_key',
    pattern: /\bSG\.[a-zA-Z0-9_-]{22,}\.[a-zA-Z0-9_-]{43,}\b/g,
    severity: 'critical',
    fix: 'Move this SendGrid API key to an environment variable.',
  },
];

const CLIENT_SIDE_PATH_PATTERNS = [
  /^(src\/)?components\//,
  /^(src\/)?pages\//,
  /^(src\/)?app\//,
  /^(src\/)?hooks\//,
  /^(src\/)?lib\//,
  /\.(tsx|jsx)$/,
];

const SERVER_SIDE_PATH_EXCLUSIONS = [
  /route\.(ts|js)$/,
  /server\.(ts|js)$/,
  /api\//,
  /actions\.(ts|js)$/,
  /middleware\.(ts|js)$/,
];

function isClientSidePath(filePath) {
  const isClientLike = CLIENT_SIDE_PATH_PATTERNS.some((p) => p.test(filePath));
  const isServerExcluded = SERVER_SIDE_PATH_EXCLUSIONS.some((p) => p.test(filePath));
  return isClientLike && !isServerExcluded;
}

function scanForHardcodedSecrets(fileContent, filePath) {
  const findings = [];
  const lines = fileContent.split('\n');
  for (const rule of SECRET_PATTERNS) {
    rule.pattern.lastIndex = 0;
    let match;
    while ((match = rule.pattern.exec(fileContent)) !== null) {
      const before = fileContent.slice(0, match.index);
      const lineNumber = before.split('\n').length;
      const snippet = (lines[lineNumber - 1] ?? '').trim().slice(0, 120);
      findings.push({ findingId: `${rule.ruleId}:${filePath}:${lineNumber}`, ruleId: rule.ruleId, severity: rule.severity, filePath, lineNumber, snippet, fix: rule.fix });
    }
    rule.pattern.lastIndex = 0;
  }
  return findings;
}

function scanForRlsBypassVulnerabilities(fileContent, filePath) {
  if (!isClientSidePath(filePath)) return [];
  const findings = [];
  const lines = fileContent.split('\n');
  const pattern = /createClient\s*\([^)]*(?:SERVICE_ROLE|service_role|serviceRole)[^)]*\)/g;
  let match;
  while ((match = pattern.exec(fileContent)) !== null) {
    const lineNumber = fileContent.slice(0, match.index).split('\n').length;
    const snippet = (lines[lineNumber - 1] ?? '').trim().slice(0, 120);
    findings.push({ findingId: `rls_bypass_client_service_role:${filePath}:${lineNumber}`, ruleId: 'rls_bypass_client_service_role', severity: 'critical', filePath, lineNumber, snippet, fix: 'Never use the Supabase service role key in client-side code.' });
  }
  return findings;
}

function scanForExposedAdminRoutes(fileContent, filePath) {
  if (!isClientSidePath(filePath)) return [];
  const findings = [];
  const lines = fileContent.split('\n');
  const pattern = /localStorage\.getItem\s*\(\s*["'](?:role|isAdmin|admin|is_admin|userRole|user_role)["']\s*\)/g;
  let match;
  while ((match = pattern.exec(fileContent)) !== null) {
    const lineNumber = fileContent.slice(0, match.index).split('\n').length;
    const snippet = (lines[lineNumber - 1] ?? '').trim().slice(0, 120);
    findings.push({ findingId: `exposed_admin_route_localstorage:${filePath}:${lineNumber}`, ruleId: 'exposed_admin_route_localstorage', severity: 'high', filePath, lineNumber, snippet, fix: 'Do not use localStorage for admin access control. Implement server-side role checks.' });
  }
  return findings;
}

function scanForUnprotectedApiEndpoints(fileContent, filePath) {
  if (!/(route\.(ts|js)|api\/|handler\.(ts|js))/.test(filePath)) return [];
  const findings = [];
  const lines = fileContent.split('\n');
  const firstLines = lines.slice(0, 30).join('\n');
  const hasAuthCheck = /\b(?:getServerSession|auth\(\)|verifyJwt|authenticate|requireAuth|withAuth|getSession|supabase\.auth|createServerClient)\b/.test(firstLines);
  const pattern = /export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE|handler)\b/g;
  let match;
  while ((match = pattern.exec(fileContent)) !== null) {
    if (!hasAuthCheck) {
      const lineNumber = fileContent.slice(0, match.index).split('\n').length;
      const snippet = (lines[lineNumber - 1] ?? '').trim().slice(0, 120);
      findings.push({ findingId: `unprotected_api_endpoint:${filePath}:${lineNumber}`, ruleId: 'unprotected_api_endpoint', severity: 'high', filePath, lineNumber, snippet, fix: 'Add authentication to this API route.' });
    }
  }
  return findings;
}

const CORS_WILDCARD_PATTERNS = [
  /cors\s*\(\s*\{[^}]*origin\s*:\s*(?:'[*]'|"[*]"|true)/g,
  /setHeader\s*\(\s*['"]Access-Control-Allow-Origin['"]\s*,\s*['"][*]['"]\s*\)/g,
  /(?:c\.header|res\.header)\s*\(\s*['"]Access-Control-Allow-Origin['"]\s*,\s*['"][*]['"]\s*\)/g,
];

function scanForCorsMisconfigurations(fileContent, filePath) {
  if (!/(route\.(ts|js)|api\/|handler\.(ts|js)|server\.(ts|js)|middleware\.(ts|js)|index\.(ts|js))/.test(filePath)) return [];
  const findings = [];
  const lines = fileContent.split('\n');
  for (const pattern of CORS_WILDCARD_PATTERNS) {
    pattern.lastIndex = 0;
    let match;
    while ((match = pattern.exec(fileContent)) !== null) {
      const lineNumber = fileContent.slice(0, match.index).split('\n').length;
      const snippet = (lines[lineNumber - 1] ?? '').trim().slice(0, 120);
      findings.push({ findingId: `cors_wildcard_origin:${filePath}:${lineNumber}`, ruleId: 'cors_wildcard_origin', severity: 'high', filePath, lineNumber, snippet, fix: "Replace the wildcard CORS origin with an explicit allowlist of trusted domains." });
    }
    pattern.lastIndex = 0;
  }
  return findings;
}

const SQL_INJECTION_PATTERNS = [
  { pattern: /`\s*(?:SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER)\s[^`]*\$\{[^}]+\}[^`]*`/gi, fix: 'Use parameterised queries instead of string interpolation in SQL.' },
  { pattern: /["'](?:SELECT|INSERT|UPDATE|DELETE)\s[^"']*["']\s*\+\s*(?!["'])/gi, fix: 'Use parameterised queries instead of string concatenation.' },
];

function scanForSqlInjection(fileContent, filePath) {
  const findings = [];
  const lines = fileContent.split('\n');
  const seen = new Set();
  for (const rule of SQL_INJECTION_PATTERNS) {
    rule.pattern.lastIndex = 0;
    let match;
    while ((match = rule.pattern.exec(fileContent)) !== null) {
      const lineNumber = fileContent.slice(0, match.index).split('\n').length;
      const key = `${filePath}:${lineNumber}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const snippet = (lines[lineNumber - 1] ?? '').trim().slice(0, 120);
      findings.push({ findingId: `sql_injection:${filePath}:${lineNumber}`, ruleId: 'sql_injection', severity: 'critical', filePath, lineNumber, snippet, fix: rule.fix });
    }
    rule.pattern.lastIndex = 0;
  }
  return findings;
}

const AI_SDK_IMPORT_PATTERN = /from ['"](?:openai|@anthropic-ai\/sdk|ai|@ai-sdk\/|langchain|llamaindex)/;

function scanForPromptInjection(fileContent, filePath) {
  if (!AI_SDK_IMPORT_PATTERN.test(fileContent)) return [];
  const findings = [];
  const lines = fileContent.split('\n');
  const pattern = /`[^`]*\$\{[^}]*\b(?:req\.body|req\.params|req\.query|params\.|searchParams\.|userInput|userMessage|userPrompt)\b[^}]*\}[^`]*`/g;
  let match;
  while ((match = pattern.exec(fileContent)) !== null) {
    const lineNumber = fileContent.slice(0, match.index).split('\n').length;
    const snippet = (lines[lineNumber - 1] ?? '').trim().slice(0, 120);
    findings.push({ findingId: `llm_prompt_injection:${filePath}:${lineNumber}`, ruleId: 'llm_prompt_injection', severity: 'high', filePath, lineNumber, snippet, fix: 'Sanitize and validate user input before including it in LLM prompts.' });
  }
  pattern.lastIndex = 0;
  return findings;
}

function scanForInsecureLlmOutputHandling(fileContent, filePath) {
  if (!AI_SDK_IMPORT_PATTERN.test(fileContent)) return [];
  const findings = [];
  const lines = fileContent.split('\n');
  const sinks = [
    /dangerouslySetInnerHTML\s*=\s*\{\s*\{?\s*__html\s*:\s*\w*(?:response|completion|output|result|content|message|text)\w*/g,
    /\beval\s*\(\s*\w*(?:response|completion|output|result|content|message|text)\w*/g,
    /new\s+Function\s*\(\s*\w*(?:response|completion|output|result|content|message|text)\w*/g,
  ];
  for (const pattern of sinks) {
    pattern.lastIndex = 0;
    let match;
    while ((match = pattern.exec(fileContent)) !== null) {
      const lineNumber = fileContent.slice(0, match.index).split('\n').length;
      const snippet = (lines[lineNumber - 1] ?? '').trim().slice(0, 120);
      findings.push({ findingId: `llm_insecure_output_handling:${filePath}:${lineNumber}`, ruleId: 'llm_insecure_output_handling', severity: 'high', filePath, lineNumber, snippet, fix: 'Never execute or render raw LLM output as code or HTML.' });
    }
    pattern.lastIndex = 0;
  }
  return findings;
}

function scanForMissingLlmTokenLimit(fileContent, filePath) {
  if (!AI_SDK_IMPORT_PATTERN.test(fileContent)) return [];
  const findings = [];
  const lines = fileContent.split('\n');
  const pattern = /\b(?:chat\.completions\.create|messages\.create|generateText|streamText|createChatCompletion)\s*\(/g;
  const hasLimit = /\bmax(?:_tokens|Tokens|_completion_tokens|CompletionTokens)\b/;
  let match;
  while ((match = pattern.exec(fileContent)) !== null) {
    const window = fileContent.slice(match.index, match.index + 600);
    if (!hasLimit.test(window)) {
      const lineNumber = fileContent.slice(0, match.index).split('\n').length;
      const snippet = (lines[lineNumber - 1] ?? '').trim().slice(0, 120);
      findings.push({ findingId: `llm_missing_token_limit:${filePath}:${lineNumber}`, ruleId: 'llm_missing_token_limit', severity: 'medium', filePath, lineNumber, snippet, fix: 'Set an explicit max_tokens limit on all LLM API calls.' });
    }
  }
  pattern.lastIndex = 0;
  return findings;
}

function scanForSensitiveDataInPrompt(fileContent, filePath) {
  if (!AI_SDK_IMPORT_PATTERN.test(fileContent)) return [];
  const findings = [];
  const lines = fileContent.split('\n');
  const pattern = /`[^`]*\$\{[^}]*process\.env\.[A-Z_]+[^}]*\}[^`]*`/g;
  let match;
  while ((match = pattern.exec(fileContent)) !== null) {
    const lineNumber = fileContent.slice(0, match.index).split('\n').length;
    const snippet = (lines[lineNumber - 1] ?? '').trim().slice(0, 120);
    findings.push({ findingId: `llm_sensitive_data_in_prompt:${filePath}:${lineNumber}`, ruleId: 'llm_sensitive_data_in_prompt', severity: 'high', filePath, lineNumber, snippet, fix: 'Never interpolate environment variables into LLM prompts.' });
  }
  pattern.lastIndex = 0;
  return findings;
}

function scanForExcessiveAgency(fileContent, filePath) {
  if (!AI_SDK_IMPORT_PATTERN.test(fileContent)) return [];
  const findings = [];
  const lines = fileContent.split('\n');
  const pattern = /\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|writeFileSync|writeFile|unlink|unlinkSync|rmSync)\s*\(/g;
  let match;
  while ((match = pattern.exec(fileContent)) !== null) {
    const lineNumber = fileContent.slice(0, match.index).split('\n').length;
    const snippet = (lines[lineNumber - 1] ?? '').trim().slice(0, 120);
    findings.push({ findingId: `llm_excessive_agency:${filePath}:${lineNumber}`, ruleId: 'llm_excessive_agency', severity: 'high', filePath, lineNumber, snippet, fix: 'AI agents must not have unconstrained access to shell execution or filesystem writes.' });
  }
  pattern.lastIndex = 0;
  return findings;
}

function scanForSsrf(fileContent, filePath) {
  const findings = [];
  const lines = fileContent.split('\n');
  const pattern = /\b(?:fetch|axios\.(?:get|post|put|delete|request)|https?\.(?:get|request))\s*\(/g;
  const userControlledUrl = /\b(?:req\.body|req\.params|req\.query|params\.|searchParams\.)\b/;
  let match;
  while ((match = pattern.exec(fileContent)) !== null) {
    const window = fileContent.slice(Math.max(0, match.index - 400), match.index + 400);
    if (userControlledUrl.test(window)) {
      const lineNumber = fileContent.slice(0, match.index).split('\n').length;
      const snippet = (lines[lineNumber - 1] ?? '').trim().slice(0, 120);
      findings.push({ findingId: `ssrf_user_controlled_url:${filePath}:${lineNumber}`, ruleId: 'ssrf_user_controlled_url', severity: 'high', filePath, lineNumber, snippet, fix: 'Never pass user-supplied URLs directly to fetch. Validate against an allowlist.' });
    }
  }
  pattern.lastIndex = 0;
  return findings;
}

function scanForUnpinnedAiDependencies(fileContent, filePath) {
  if (!filePath.endsWith('package.json')) return [];
  const findings = [];
  const lines = fileContent.split('\n');
  const pattern = /["'](?:openai|@anthropic-ai\/sdk|ai|langchain|llamaindex|@ai-sdk\/[a-z-]+)["']\s*:\s*["'](?:\*|latest|next|x)['"]/g;
  let match;
  while ((match = pattern.exec(fileContent)) !== null) {
    const lineNumber = fileContent.slice(0, match.index).split('\n').length;
    const snippet = (lines[lineNumber - 1] ?? '').trim().slice(0, 120);
    findings.push({ findingId: `llm_unpinned_ai_dep:${filePath}:${lineNumber}`, ruleId: 'llm_unpinned_ai_dep', severity: 'medium', filePath, lineNumber, snippet, fix: 'Pin AI SDK versions to an exact version to avoid supply-chain attacks.' });
  }
  pattern.lastIndex = 0;
  return findings;
}

function scanForWeakCryptography(fileContent, filePath) {
  const findings = [];
  const lines = fileContent.split('\n');
  const rules = [
    { pattern: /createHash\s*\(\s*['"](?:md5|sha1)['"]\s*\)/gi, severity: 'medium', fix: 'Replace MD5/SHA-1 with SHA-256 or SHA-512.' },
    { pattern: /\bcreateCipher\s*\(/g, severity: 'high', fix: 'Replace createCipher with createCipheriv and supply a random IV.' },
    { pattern: /Math\.random\s*\(\s*\)[^;,)]*(?:token|secret|password|key|nonce|salt|uuid|id)/gi, severity: 'high', fix: 'Use crypto.randomBytes() instead of Math.random() for security tokens.' },
  ];
  for (const { pattern, severity, fix } of rules) {
    pattern.lastIndex = 0;
    let match;
    while ((match = pattern.exec(fileContent)) !== null) {
      const lineNumber = fileContent.slice(0, match.index).split('\n').length;
      const snippet = (lines[lineNumber - 1] ?? '').trim().slice(0, 120);
      findings.push({ findingId: `weak_cryptography:${filePath}:${lineNumber}`, ruleId: 'weak_cryptography', severity, filePath, lineNumber, snippet, fix });
    }
    pattern.lastIndex = 0;
  }
  return findings;
}

function scanForCommandInjection(fileContent, filePath) {
  const findings = [];
  const lines = fileContent.split('\n');
  const patterns = [
    /\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\(\s*`[^`]*\$\{[^}]*\b(?:req\.|params\.|searchParams\.|userInput|cmd|command)\b[^}]*\}[^`]*`/g,
    /\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\(\s*(?:['"][^'"]+['"]\s*\+[^,)]*(?:req\.|params\.|searchParams\.)|(?:req\.|params\.|searchParams\.)[^,)]*\+)/g,
  ];
  for (const pattern of patterns) {
    pattern.lastIndex = 0;
    let match;
    while ((match = pattern.exec(fileContent)) !== null) {
      const lineNumber = fileContent.slice(0, match.index).split('\n').length;
      const snippet = (lines[lineNumber - 1] ?? '').trim().slice(0, 120);
      findings.push({ findingId: `command_injection:${filePath}:${lineNumber}`, ruleId: 'command_injection', severity: 'critical', filePath, lineNumber, snippet, fix: 'Never interpolate user input into shell commands. Use execFile with a fixed command and an array of arguments.' });
    }
    pattern.lastIndex = 0;
  }
  return findings;
}

function scanForInsecureJwt(fileContent, filePath) {
  const findings = [];
  const lines = fileContent.split('\n');
  const rules = [
    { pattern: /\balgorithm\s*:\s*['"]none['"]/gi, severity: 'critical', fix: 'Never set the JWT algorithm to "none".' },
    { pattern: /\balgorithms\s*:\s*\[\s*['"]none['"]/g, severity: 'critical', fix: 'Remove "none" from the allowed algorithms list.' },
    { pattern: /\bignoreExpiration\s*:\s*true\b/g, severity: 'high', fix: 'Remove ignoreExpiration: true. Always validate token expiration.' },
  ];
  for (const { pattern, severity, fix } of rules) {
    pattern.lastIndex = 0;
    let match;
    while ((match = pattern.exec(fileContent)) !== null) {
      const lineNumber = fileContent.slice(0, match.index).split('\n').length;
      const snippet = (lines[lineNumber - 1] ?? '').trim().slice(0, 120);
      findings.push({ findingId: `insecure_jwt:${filePath}:${lineNumber}`, ruleId: 'insecure_jwt', severity, filePath, lineNumber, snippet, fix });
    }
    pattern.lastIndex = 0;
  }
  return findings;
}

function scanForInsecureDeserialization(fileContent, filePath) {
  const findings = [];
  const lines = fileContent.split('\n');
  const rules = [
    { pattern: /\beval\s*\(\s*(?:JSON\.parse\s*\(|req\.body|req\.params|req\.query)/g, fix: 'Never pass parsed JSON or user input to eval().' },
    { pattern: /new\s+Function\s*\(\s*(?:JSON\.parse\s*\(|req\.body|req\.params|req\.query)/g, fix: 'Never construct functions from user input or parsed JSON.' },
    { pattern: /\bdeserialize\s*\(\s*(?:req\.|JSON\.parse\s*\(req\.)/g, fix: 'Validate the schema strictly before deserializing untrusted data.' },
  ];
  for (const { pattern, fix } of rules) {
    pattern.lastIndex = 0;
    let match;
    while ((match = pattern.exec(fileContent)) !== null) {
      const lineNumber = fileContent.slice(0, match.index).split('\n').length;
      const snippet = (lines[lineNumber - 1] ?? '').trim().slice(0, 120);
      findings.push({ findingId: `insecure_deserialization:${filePath}:${lineNumber}`, ruleId: 'insecure_deserialization', severity: 'critical', filePath, lineNumber, snippet, fix });
    }
    pattern.lastIndex = 0;
  }
  return findings;
}

function scanForPathTraversal(fileContent, filePath) {
  const findings = [];
  const lines = fileContent.split('\n');
  const rules = [
    { pattern: /\b(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync)\s*\(\s*(?:req\.(?:body|params|query)|params\.|searchParams\.)/g, severity: 'high', fix: 'Never use user-supplied values as filesystem paths directly.' },
    { pattern: /\bsendFile\s*\(\s*(?:req\.(?:body|params|query)|params\.|searchParams\.)/g, severity: 'high', fix: 'Do not pass user input directly to sendFile().' },
    { pattern: /path\.(?:join|resolve)\s*\([^)]*(?:req\.(?:body|params|query)|params\.|searchParams\.)[^)]*\)/g, severity: 'medium', fix: 'After joining paths, assert the result starts with your intended base directory.' },
  ];
  for (const { pattern, severity, fix } of rules) {
    pattern.lastIndex = 0;
    let match;
    while ((match = pattern.exec(fileContent)) !== null) {
      const lineNumber = fileContent.slice(0, match.index).split('\n').length;
      const snippet = (lines[lineNumber - 1] ?? '').trim().slice(0, 120);
      findings.push({ findingId: `path_traversal:${filePath}:${lineNumber}`, ruleId: 'path_traversal', severity, filePath, lineNumber, snippet, fix });
    }
    pattern.lastIndex = 0;
  }
  return findings;
}

function scanForPrototypePollution(fileContent, filePath) {
  const findings = [];
  const lines = fileContent.split('\n');
  const patterns = [
    /Object\.assign\s*\(\s*[^,)]+,\s*(?:req\.body|req\.query|req\.params)\b/g,
    /(?:\b_\b|lodash)\.merge\s*\(\s*[^,)]+,\s*(?:req\.body|req\.query|req\.params)\b/g,
    /(?:\$|jQuery)\.extend\s*\(\s*true\s*,\s*[^,)]+,\s*(?:req\.body|req\.query|req\.params)\b/g,
  ];
  for (const pattern of patterns) {
    pattern.lastIndex = 0;
    let match;
    while ((match = pattern.exec(fileContent)) !== null) {
      const lineNumber = fileContent.slice(0, match.index).split('\n').length;
      const snippet = (lines[lineNumber - 1] ?? '').trim().slice(0, 120);
      findings.push({ findingId: `prototype_pollution:${filePath}:${lineNumber}`, ruleId: 'prototype_pollution', severity: 'high', filePath, lineNumber, snippet, fix: 'Sanitize user-supplied objects before merging. Strip __proto__, constructor, and prototype keys.' });
    }
    pattern.lastIndex = 0;
  }
  return findings;
}

function computeSecurityScore(findings) {
  const weights = { critical: 25, high: 10, medium: 3, low: 1, info: 0 };
  const penalty = findings.reduce((acc, f) => acc + (weights[f.severity] ?? 0), 0);
  return Math.max(0, Math.min(100, 100 - penalty));
}

const SOURCE_EXTENSIONS = /\.(ts|tsx|js|jsx|mjs|cjs|py|rb|go|java|php|cs)$/;
const PACKAGE_JSON_PATTERN = /(?:^|\/)package\.json$/;
const EXCLUDED_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.next', 'out', '.turbo', 'coverage']);

async function walkDir(dir) {
  const entries = await readdir(dir, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    if (entry.name.startsWith('.') && entry.isDirectory()) continue;
    if (entry.isDirectory() && EXCLUDED_DIRS.has(entry.name)) continue;
    const fullPath = join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...(await walkDir(fullPath)));
    } else if (entry.isFile() && (SOURCE_EXTENSIONS.test(entry.name) || entry.name === 'package.json')) {
      files.push(fullPath);
    }
  }
  return files;
}

async function scanLocalDirectory(dir) {
  const allFiles = await walkDir(dir);
  const findings = [];

  await Promise.all(
    allFiles.map(async (absolutePath) => {
      const relPath = relative(dir, absolutePath).replace(/\\/g, '/');
      let content;
      try {
        content = await readFile(absolutePath, 'utf8');
      } catch {
        return;
      }
      findings.push(
        ...scanForHardcodedSecrets(content, relPath),
        ...scanForRlsBypassVulnerabilities(content, relPath),
        ...scanForExposedAdminRoutes(content, relPath),
        ...scanForUnprotectedApiEndpoints(content, relPath),
        ...scanForCorsMisconfigurations(content, relPath),
        ...scanForSqlInjection(content, relPath),
        ...scanForPromptInjection(content, relPath),
        ...scanForInsecureLlmOutputHandling(content, relPath),
        ...scanForMissingLlmTokenLimit(content, relPath),
        ...scanForSensitiveDataInPrompt(content, relPath),
        ...scanForExcessiveAgency(content, relPath),
        ...scanForSsrf(content, relPath),
        ...scanForUnpinnedAiDependencies(content, relPath),
        ...scanForWeakCryptography(content, relPath),
        ...scanForCommandInjection(content, relPath),
        ...scanForInsecureJwt(content, relPath),
        ...scanForInsecureDeserialization(content, relPath),
        ...scanForPathTraversal(content, relPath),
        ...scanForPrototypePollution(content, relPath),
      );
    }),
  );

  const sourceFileCount = allFiles.filter((f) => !PACKAGE_JSON_PATTERN.test(f)).length;

  return {
    findings,
    summary: {
      criticalCount: findings.filter((f) => f.severity === 'critical').length,
      highCount: findings.filter((f) => f.severity === 'high').length,
      mediumCount: findings.filter((f) => f.severity === 'medium').length,
      lowCount: findings.filter((f) => f.severity === 'low').length,
      rlsBypassCount: findings.filter((f) => f.ruleId.startsWith('rls_bypass')).length,
      apiAuthCount: findings.filter((f) => f.ruleId === 'unprotected_api_endpoint').length,
      promptInjectionCount: findings.filter((f) => f.ruleId === 'llm_prompt_injection').length,
      insecureLlmOutputCount: findings.filter((f) => f.ruleId === 'llm_insecure_output_handling').length,
      missingTokenLimitCount: findings.filter((f) => f.ruleId === 'llm_missing_token_limit').length,
      sensDataInPromptCount: findings.filter((f) => f.ruleId === 'llm_sensitive_data_in_prompt').length,
      excessiveAgencyCount: findings.filter((f) => f.ruleId === 'llm_excessive_agency').length,
      ssrfCount: findings.filter((f) => f.ruleId === 'ssrf_user_controlled_url').length,
      unpinnedAiDepCount: findings.filter((f) => f.ruleId === 'llm_unpinned_ai_dep').length,
      weakCryptoCount: findings.filter((f) => f.ruleId === 'weak_cryptography').length,
      commandInjectionCount: findings.filter((f) => f.ruleId === 'command_injection').length,
      insecureJwtCount: findings.filter((f) => f.ruleId === 'insecure_jwt').length,
      insecureDeserializationCount: findings.filter((f) => f.ruleId === 'insecure_deserialization').length,
      pathTraversalCount: findings.filter((f) => f.ruleId === 'path_traversal').length,
      prototypePollutionCount: findings.filter((f) => f.ruleId === 'prototype_pollution').length,
      securityScore: computeSecurityScore(findings),
      filesScanned: sourceFileCount,
    },
  };
}

// --- Action entrypoint ---

async function run() {
  const apiUrl = (core.getInput('api_url') || 'https://api.trusta.dev').replace(/\/$/, '');
  const secret = core.getInput('collector_secret');

  if (!secret) {
    core.setFailed('collector_secret input is required.');
    return;
  }

  const headers = {
    'Content-Type': 'application/json',
    Authorization: `Bearer ${secret}`,
  };

  const runId = process.env['GITHUB_RUN_ID'] ?? 'unknown';
  const sha = process.env['GITHUB_SHA'] ?? 'unknown';
  const ref = process.env['GITHUB_REF_NAME'] ?? process.env['GITHUB_REF'] ?? 'unknown';
  const workflow = process.env['GITHUB_WORKFLOW'] ?? 'unknown';
  const actor = process.env['GITHUB_ACTOR'] ?? 'unknown';
  const repoUrl = process.env['GITHUB_REPOSITORY']
    ? `https://github.com/${process.env['GITHUB_REPOSITORY']}`
    : null;
  const observedAt = new Date().toISOString();
  const sourceRef = `run-${runId}`;

  // 1. Heartbeat
  try {
    core.info('Sending heartbeat...');
    const res = await fetch(`${apiUrl}/ingest/heartbeat`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ sourceRef }),
    });
    if (!res.ok) {
      const text = await res.text().catch(() => '');
      core.warning(`Heartbeat failed (${res.status}): ${text}`);
    } else {
      core.info('Heartbeat sent.');
    }
  } catch (err) {
    core.warning(`Heartbeat error: ${err instanceof Error ? err.message : String(err)}`);
  }

  // 2. Build provenance
  try {
    core.info('Sending build provenance...');
    const res = await fetch(`${apiUrl}/ingest/evidence`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        evidenceType: 'build_provenance',
        sourceType: 'github_actions',
        sourceRef,
        observedAt,
        payload: { runId, sha, ref, workflow, actor, ...(repoUrl ? { repoUrl } : {}) },
      }),
    });
    if (!res.ok) {
      const text = await res.text().catch(() => '');
      core.warning(`Build provenance failed (${res.status}): ${text}`);
    } else {
      core.info('Build provenance recorded.');
    }
  } catch (err) {
    core.warning(`Build provenance error: ${err instanceof Error ? err.message : String(err)}`);
  }

  // 3. Security scan
  try {
    core.info('Running security scan...');
    const workspace = process.env['GITHUB_WORKSPACE'] ?? process.cwd();
    const result = await scanLocalDirectory(workspace);
    core.info(`Scanned ${result.summary.filesScanned} files. Score: ${result.summary.securityScore}/100. Findings: ${result.findings.length}`);

    const res = await fetch(`${apiUrl}/ingest/evidence`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        evidenceType: 'security_scan',
        sourceType: 'github_actions',
        sourceRef,
        observedAt,
        payload: {
          ...result.summary,
          findings: result.findings.slice(0, 200),
          repoUrl,
          ref,
          sha,
        },
      }),
    });
    if (!res.ok) {
      const text = await res.text().catch(() => '');
      core.warning(`Scan evidence failed (${res.status}): ${text}`);
    } else {
      core.info('Scan evidence recorded.');
    }
  } catch (err) {
    core.warning(`Scan error: ${err instanceof Error ? err.message : String(err)}`);
  }
}

run().catch((err) => {
  core.setFailed(`Trusta action failed: ${err instanceof Error ? err.message : String(err)}`);
});
