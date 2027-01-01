import { PEM_HEADER } from '../utils/secret-values.js';

export interface SecretPattern {
  name: string;
  regex: RegExp;
  /**
   * Context guard for prefix-less formats (e.g. Pinecone keys are bare
   * UUIDs). When set, the pattern only fires when the env var KEY matches
   * this regex; without it, generic 36-40 char strings and UUIDs would be
   * flagged as CRITICAL secrets everywhere. Bare-format values still get
   * caught by the entropy detector in the scanner.
   */
  keyContext?: RegExp;
}

export const SECRET_PATTERNS: SecretPattern[] = [
  { name: 'GitHub Token', regex: /gh[pousr]_[A-Za-z0-9_]{36,}/ },
  { name: 'GitHub Fine-grained PAT', regex: /github_pat_[A-Za-z0-9_]{82}/ },
  { name: 'AWS Access Key ID', regex: /(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}/ },
  // AWS Secret Access Key requires high entropy - handled by entropy scanner, not regex alone
  { name: 'Stripe Secret Key', regex: /sk_(?:live|test)_[0-9a-zA-Z]{24}/ },
  { name: 'Stripe Restricted Key', regex: /rk_(?:live|test)_[0-9a-zA-Z]{24}/ },
  { name: 'Stripe Webhook Secret', regex: /whsec_[a-zA-Z0-9]{16,}/ },
  { name: 'Stripe Publishable Key', regex: /pk_(?:live|test)_[0-9a-zA-Z]{24}/ },
  { name: 'Anthropic API Key', regex: /sk-ant-[a-zA-Z0-9_-]{20,}/ },
  { name: 'OpenAI API Key', regex: /sk-[a-zA-Z0-9]{48}/ },
  { name: 'OpenAI Project Key', regex: /sk-proj-[a-zA-Z0-9]{48}/ },
  { name: 'Slack Bot Token', regex: /xoxb-[0-9]{8,14}-[0-9A-Za-z-]{18,}/ },
  { name: 'Slack User Token', regex: /xoxp-[A-Za-z0-9]{11,13}-[A-Za-z0-9]{11,13}-[a-zA-Z0-9]{24}/ },
  { name: 'Google Cloud API Key', regex: /AIza[0-9A-Za-z-_]{35}/ },
  { name: 'Google OAuth Client Secret', regex: /GOCSPX-[a-zA-Z0-9-_]{28}/ },
  { name: 'Supabase API Key', regex: /sbp_[a-zA-Z0-9]{34}/ },
  { name: 'JWT Token', regex: /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9-_=]+\.eyJ[A-Za-z0-9-_=]+\.[A-Za-z0-9-_.+/=]+/ },
  // Firebase uses same AIza prefix as Google Cloud - deduplicated intentionally
  { name: 'Vercel API Token', regex: /\bv1\.[a-zA-Z0-9]{24}\b/ },
  { name: 'Azure Connection String', regex: /AccountName=[a-zA-Z0-9]+;AccountKey=[a-zA-Z0-9/+=]{88}/ },
  { name: 'Twilio Account SID', regex: /AC[a-f0-9]{32}/ },
  { name: 'Twilio Auth Token', regex: /\bSK[a-f0-9]{32}\b/ },
  { name: 'SendGrid API Key', regex: /SG\.[a-zA-Z0-9._-]{22}\.[a-zA-Z0-9._-]{43}/ },
  { name: 'Datadog API Key', regex: /\bddapi_[a-f0-9]{32}\b/ },
  { name: 'HuggingFace Token', regex: /hf_[a-zA-Z0-9]{34}/ },
  // Pinecone keys are bare UUIDs; only detectable when the key name says so.
  { name: 'Pinecone API Key', regex: /[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}/, keyContext: /pinecone/i },
  { name: 'Cohere API Key', regex: /\bco_[a-zA-Z0-9]{40}\b/ },
  { name: 'Replicate API Token', regex: /r8_[a-zA-Z0-9]{37}/ },
  { name: 'Mistral API Key', regex: /\bmsk_[a-zA-Z0-9]{32}\b/ },
  { name: 'Groq API Key', regex: /gsk_[a-zA-Z0-9]{52}/ },
  { name: 'Deepseek API Key', regex: /sk-[a-f0-9]{32}/ },
  { name: 'Perplexity API Key', regex: /pplx-[a-zA-Z0-9]{48}/ },
  // Together keys are bare 64-char hex; only detectable from the key name.
  { name: 'Together AI API Key', regex: /\b[a-f0-9]{64}\b/, keyContext: /together/i },
  { name: 'GitLab Token', regex: /glpat-[a-zA-Z0-9\-]{20}/ },
  { name: 'NPM Token', regex: /\bnpm_[a-zA-Z0-9]{36}\b/ },
  { name: 'PyPI Token', regex: /\bpypi-[a-zA-Z0-9-_]{20,}\b/ },
  { name: 'Docker Hub Token', regex: /\bdckr_pat_[a-zA-Z0-9-_]{27}\b/ },
  // Cloudflare tokens are bare 40-char strings; key-name gated.
  { name: 'Cloudflare API Token', regex: /\b[a-zA-Z0-9_-]{40}\b/, keyContext: /cloudflare|cf[_-]?api|CF_API/i },
  // Heroku API keys are bare UUIDs; key-name gated.
  { name: 'Heroku API Key', regex: /\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b/, keyContext: /heroku/i },
  // Railway tokens are bare 36-char strings; key-name gated.
  { name: 'Railway Token', regex: /\b[a-zA-Z0-9_-]{36}\b/, keyContext: /railway/i },
  { name: 'DigitalOcean Token', regex: /\bdop_v1_[a-f0-9]{64}\b/ },
  { name: 'PlanetScale Token', regex: /\bpscale_tkn_[a-zA-Z0-9-_]{43}\b/ },
  { name: 'Neon Database Token', regex: /\bdb_[a-zA-Z0-9]{32}\b/ },
  { name: 'Private Key', regex: PEM_HEADER },
  // Bounded to a single line with no whitespace in any field (matches the
  // extraction regex in secret-scanner.ts). The old [^:]+/[^@]+ classes
  // matched across newlines, joining an unrelated URL early in a source
  // file to the nearest later '@' (e.g. a jsdoc "@param") - confirmed
  // false-positive shape from the run2 ecosystem scan (FP-REVIEW-2026-09-05).
  { name: 'Database URL with Credentials', regex: /[a-zA-Z][a-zA-Z0-9+.-]{0,40}:\/\/[^:@/\s]{0,256}:[^@/\s]{1,1024}@[^/\s]/ },
  { name: 'xAI / Grok API Key', regex: /xai-[a-zA-Z0-9]{50,}/ },
  { name: 'Cerebras API Key', regex: /csk-[a-zA-Z0-9]{50,}/ },
  { name: 'Fireworks AI API Key', regex: /fw_[a-zA-Z0-9]{40,}/ },
  { name: 'ElevenLabs API Key', regex: /\bxi-api-key-[a-zA-Z0-9]{32}\b/ },
  { name: 'Tavily API Key', regex: /tvly-[a-zA-Z0-9]{32}/ },
  { name: 'Resend API Key', regex: /\bre_[a-zA-Z0-9]{32}\b/ },
  { name: 'Linear API Key', regex: /lin_api_[a-zA-Z0-9]{40}/ },
  { name: 'Notion Integration Token', regex: /secret_[a-zA-Z0-9]{43}/ },
  // Prefixed formats as published in the providers' docs and gitleaks' rules.
  { name: 'OpenAI Scoped Key', regex: /sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}/ },
  { name: 'OpenRouter API Key', regex: /sk-or-v1-[a-f0-9]{64}/ },
  { name: 'Slack App Token', regex: /xapp-\d-[A-Z0-9]+-\d+-[a-z0-9]{32,}/ },
  { name: 'Slack Webhook URL', regex: /hooks\.slack\.com\/(?:services|workflows|triggers)\/[A-Za-z0-9+/]{43,}/ },
  { name: 'Telegram Bot Token', regex: /\b\d{8,10}:AA[A-Za-z0-9_-]{32,35}/ },
  { name: 'Shopify Token', regex: /shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}/ },
  { name: 'Airtable Personal Access Token', regex: /\bpat[A-Za-z0-9]{14}\.[a-f0-9]{64}\b/ },
  { name: 'Atlassian API Token', regex: /\bATATT3[A-Za-z0-9_=-]{100,}/ },
  { name: 'Notion API Token', regex: /\bntn_[0-9]{11}[A-Za-z0-9]{35}\b/ },
  { name: 'HubSpot Private App Token', regex: /\bpat-(?:na|eu|ap)\d-[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b/ },
  { name: 'Figma Token', regex: /\bfigd_[A-Za-z0-9_-]{40,}/ },
  { name: 'Postman API Key', regex: /PMAK-[a-f0-9]{24}-[a-f0-9]{34}/ },
  { name: 'Grafana Token', regex: /\bgl(?:sa_[A-Za-z0-9]{32}_[a-fA-F0-9]{8}|c_[A-Za-z0-9+/]{32,})/ },
  { name: 'New Relic User Key', regex: /\bNRAK-[A-Z0-9]{27}\b/ },
  { name: 'Vault Token', regex: /\bhv[sb]\.[A-Za-z0-9_-]{90,}/ },
  { name: 'age Secret Key', regex: /AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}/ },
  { name: 'Databricks Token', regex: /\bdapi[a-f0-9]{32}\b/ },
  { name: 'GitLab Deploy or Runner Token', regex: /\bgl(?:dt|rt|soat|cbt|ft)-[0-9a-zA-Z_-]{20}/ },
  { name: 'Sentry Token', regex: /\bsntry(?:u_[a-f0-9]{64}|s_eyJ[A-Za-z0-9+/=_]{40,})/ },
  { name: 'Pulumi Token', regex: /\bpul-[a-f0-9]{40}\b/ },
];
