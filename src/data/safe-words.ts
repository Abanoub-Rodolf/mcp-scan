// The only words of a config that reports may show. A word missing here is
// hidden, so a missing entry costs readability and never a secret.
const words = (list: string) => new Set(list.split(/\s+/).filter(Boolean));

// The words our own report sentences use: an entry holding one of them must not
// blank it out of a finding.
const REPORT_WORDS = `
  above access accesses according accurately actions activity additional address addresses advice advisor advisory affected after
  against allow allowed allows also amounts analytics anonymize apis apparent appears args argument arguments audit auditability
  authenticated authentication authenticity automatic automatically available avoid backticks base been before better between bits
  blocklist bodies both broad built bundled call calls capabilities capability capture captures carries carry chain change char
  characters chars check checked child claims clean cleaned cleanup clear clipboard collection commercial commercially common
  community compatibility complex complies configuration confirm confirmed conflicting conflicts connection connections connects
  consent consider contacts contain contains content control controls copyleft could created credential credentials cross
  cryptographic dangerous decode defined deleted deletion dependencies dependency deprecated derivative description descriptions
  detected difficult direct direction directly directories dirs disable displayed does domain drop each egress either email encoded
  encrypt encrypted encryption endpoint endpoints enforcement enhance ensure entropy environment environments escalation evidence
  exact example excessive executes execution exfiltration explicit explicitly expose exposed expression external extra fabricated
  failed filtering finally fixed flag flow forwards found from function functions github gitignore gitlab glob grants handled
  handles hardcoded header hide high identifiers immediately implement incomplete indicate initiated injection inline inputs
  insecure instead instruct instruction instructions intended interactions into issue keychain known lack language large launch
  lead leakage legal license licenses licensing like link linked links loads locally logging long looking looks lookup loopback
  machine macos maintainer makes making malicious managed manager managers manually marked meant mechanism metadata might mimicked
  minimization misconfiguration mislead misleading missing model modelcontextprotocol modify months mount move names narrower
  natural necessary needs netcat never newer npmjs number obfuscated obfuscation official offline online only opaque open
  operations other outbound outside over override package padding parameter parameters parsed part passed passes passing paths
  pattern patterns performing permission persists personal phrases pipe pipeline pipes plain plaintext platform policies policy
  ports pose posix possible potential potentially prevent prime privacy privileged process processed processes processing prompt
  prompts proper properly properties protocol provenance provide provided public publish published publisher range reach reads
  real recorded records reference references referencing reflect registry relying remove rename renamed replace request requests
  require resolve resolved resources rest restrict restricting restrictions result retention retries reversal reverse review risk
  running runs scan schema scope score screen screenshots secrets secure security seek send sends sensitive shadowing shadows
  should signed simple sink smtp snapshot socat software specific specified standard standards stars statement status stays
  storage store stored stores streamable strictly string strings strong structured style substitution supply supported suspicious
  suspiciously switch system telemetry temporary terms that their these this through traffic transfer transmission transmit
  transmits transmitted transmitting transport trick trust trusted trusting under unencrypted unexpected unicode unintentional
  unix unknown unlicensed unmaintained unnecessary untrustworthy updated upgrade urls used uses using variable variables vector
  verdict verified verify version violation vulnerability websocket were what whether which while whitespace widely with without
  works your auth
`;

export const SAFE_WORDS = words(`${REPORT_WORDS}
  claude cursor vscode windsurf codeium cline continue support
  npx npm bunx bun pnpm pnpx yarn uvx uv pipx pip deno node python python3 py ruby java go cargo rustc php dotnet swift
  docker podman compose sh bash zsh dash ash ksh fish csh tcsh cmd cmd.exe powershell pwsh env sudo su ssh wsl eval exec
  command nohup time timeout xargs curl wget nc git make volta mise fnm nvm pyenv poetry conda rbenv asdf script
  run start serve server dlx x install add init create tool build test dev stdio http https sse ws wss mcp streamable-http
  then do else fi done set export setx setenv unset source cd echo printf exit wait and or not if for in
  -lc -ec -ce -ic -vs -is -it -itv -gx -ux -eu -xe -noprofile -noninteractive -nologo -command -file -executionpolicy
  bypass noexit -windowstyle hidden
  latest next beta alpha stable main current alpine slim nightly
  true false null none undefined auto yes no on off info debug warn error trace silent verbose quiet
  production development staging local remote default strict
  bearer basic token apikey bot password secret key user name type value
  bind volume ro rw z cached delegated readonly host port dst src source target destination
  api app apps data db database file files filesystem folder directory dir path project projects workspace repo
  repository config cache log logs tmp temp home root user users usr opt var etc bin lib srv mnt
  desktop documents downloads pictures library application support roaming appdata program windows volumes
  code src dist index mcp-server servers services service web docs examples scripts tools packages node_modules
  authorization accept content-type user-agent application/json text/event-stream
  path node_env home log_level debug port host node_options pythonpath user shell lang tmpdir
  read write list search get post query memory fetch browser shell terminal network
`);

export const QUERY_NAMES = words(`
  v version id user name type mode format lang region project workspace org team q query limit page sort
  key token api_key apikey api-key access_token auth secret sig signature password pwd code client_id transport session
`);

export const FILE_TYPES = /\.(js|mjs|cjs|ts|py|sh|ps1|bat|cmd|exe|rb|go|rs|php|jar|json|jsonc|yaml|yml|toml|ini|conf|txt|md|csv|env|db|sqlite|log|pem|key|crt|lock|html)$/i;

// The letter pairs that make up most written words: a random word has few of them.
export const COMMON_PAIRS = words(`
  th he in er an re on at en nd ti es or te of ed is it al ar st to nt ng se ha as ou io le ve co me de hi ri ro ic
  ne ea ra ce li ch ll be ma si om ur ca el ta la ns di fo ho pe ec pr no ct us ac ot il tr ly nc et ut ss so rs un
  lo wa ge ie wh ee wi em ad ol rt po we na ul ni ts mo ow pa im mi ai sh do um oc cu da ap eu op
`);
