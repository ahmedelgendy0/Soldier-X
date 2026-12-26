<#
    Soldier-X  |  Threat Intelligence Feed Monitor
    - Pulls security RSS/Atom feeds for the last N days (asked at start)
    - Tags every article with keywords, scope categories, CVE IDs and MITRE ATT&CK techniques
    - Cross-checks CVEs against the CISA Known Exploited Vulnerabilities (KEV) catalog
    - Writes a CSV and an interactive HTML report to the Desktop
    Works on Windows PowerShell 5.1 and PowerShell 7+.
#>

Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force -ErrorAction SilentlyContinue

# Windows PowerShell 5.1 defaults to old TLS versions; many feeds need TLS 1.2+
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
} catch {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}
# The built-in progress bar makes Invoke-WebRequest very slow on 5.1
$ProgressPreference = 'SilentlyContinue'

# =====================================================================
#  FEEDS  (checked Dec 2026 - dead / blocked feeds removed)
# =====================================================================
$Feeds = @(
    # --- News ---
    @{ Name = 'The Hacker News';        Url = 'https://feeds.feedburner.com/TheHackersNews' }
    @{ Name = 'Dark Reading';           Url = 'https://www.darkreading.com/rss.xml' }
    @{ Name = 'SecurityWeek';           Url = 'https://www.securityweek.com/feed/' }
    @{ Name = 'The Record';             Url = 'https://therecord.media/feed' }
    @{ Name = 'Krebs on Security';      Url = 'https://krebsonsecurity.com/feed/' }
    @{ Name = 'Infosecurity Magazine';  Url = 'https://www.infosecurity-magazine.com/rss/news/' }
    @{ Name = 'Help Net Security';      Url = 'https://www.helpnetsecurity.com/feed/' }
    @{ Name = 'Security Affairs';       Url = 'https://securityaffairs.com/feed' }
    @{ Name = 'TechRepublic Security';  Url = 'https://www.techrepublic.com/rssfeeds/topic/cybersecurity/' }
    @{ Name = 'Exploit One';            Url = 'https://www.exploitone.com/feed/' }
    @{ Name = 'Hackmageddon';           Url = 'https://www.hackmageddon.com/feed/' }
    @{ Name = 'Cyber Builders';         Url = 'https://cyberbuilders.substack.com/feed' }

    # --- Vendor threat research ---
    @{ Name = 'Kaspersky Securelist';   Url = 'https://www.securelist.com/feed/' }
    @{ Name = 'Microsoft Security';     Url = 'https://www.microsoft.com/en-us/security/blog/feed/' }
    @{ Name = 'Unit 42';                Url = 'https://unit42.paloaltonetworks.com/feed/' }
    @{ Name = 'ESET WeLiveSecurity';    Url = 'https://www.welivesecurity.com/feed/' }
    @{ Name = 'CrowdStrike';            Url = 'https://www.crowdstrike.com/blog/feed/' }
    @{ Name = 'Google Threat Intel';    Url = 'https://cloudblog.withgoogle.com/topics/threat-intelligence/rss/' }
    @{ Name = 'Check Point Research';   Url = 'https://research.checkpoint.com/feed/' }
    @{ Name = 'Cisco Talos';            Url = 'https://blog.talosintelligence.com/rss/' }
    @{ Name = 'Cisco Security';         Url = 'https://blogs.cisco.com/security/feed' }
    @{ Name = 'Rapid7';                 Url = 'https://www.rapid7.com/blog/rss/' }
    @{ Name = 'SentinelLabs';           Url = 'https://www.sentinelone.com/labs/feed/' }
    @{ Name = 'Elastic Security Labs';  Url = 'https://www.elastic.co/security-labs/rss/feed.xml' }
    @{ Name = 'Sophos X-Ops';           Url = 'https://www.sophos.com/en-us/category/threat-research/feed' }
    @{ Name = 'Huntress';               Url = 'https://www.huntress.com/blog/rss.xml' }
    @{ Name = 'Zscaler ThreatLabz';     Url = 'https://www.zscaler.com/blogs/feeds/security-research' }
    @{ Name = 'The DFIR Report';        Url = 'https://thedfirreport.com/feed/' }
    @{ Name = 'ANY.RUN';                Url = 'https://any.run/cybersecurity-blog/feed/' }
    @{ Name = 'Bitdefender Labs';       Url = 'https://www.bitdefender.com/nuxt/api/en-us/rss/labs/' }
    @{ Name = 'Malwarebytes';           Url = 'https://www.malwarebytes.com/blog/feed/index.xml' }
    @{ Name = 'Imperva';                Url = 'https://www.imperva.com/blog/feed/' }
    @{ Name = 'Heimdal';                Url = 'https://heimdalsecurity.com/blog/feed/' }
    @{ Name = 'Qualys';                 Url = 'https://blog.qualys.com/feed' }
    @{ Name = 'Quarkslab';              Url = 'https://blog.quarkslab.com/feeds/all.rss.xml' }
    @{ Name = 'SensePost';              Url = 'https://sensepost.com/rss.xml' }
    @{ Name = 'Cloudflare Security';    Url = 'https://blog.cloudflare.com/tag/security/rss' }
    @{ Name = 'Google Security Blog';   Url = 'https://feeds.feedburner.com/GoogleOnlineSecurityBlog' }
    @{ Name = 'Project Zero';           Url = 'https://projectzero.google/feed.xml' }
    @{ Name = '0patch';                 Url = 'https://0patch.com/rss.xml' }
    @{ Name = 'YesWeHack';              Url = 'https://www.yeswehack.com/rss.xml' }

    # --- Government / advisories ---
    @{ Name = 'CISA Advisories';        Url = 'https://www.cisa.gov/cybersecurity-advisories/all.xml' }
    @{ Name = 'UK NCSC';                Url = 'https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml' }
    @{ Name = 'CIS Advisories';         Url = 'https://www.cisecurity.org/feed/advisories' }
    @{ Name = 'SANS ISC';               Url = 'https://isc.sans.edu/rssfeed_full.xml' }
)

$KevUrl = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'

$UserAgents = @(
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
    'Mozilla/5.0 (compatible; Feedly/1.0; +http://www.feedly.com/fetcher.html)',
    'Mozilla/5.0 (compatible; Feedfetcher-Google; +http://www.google.com/feedfetcher.html)'
)

# =====================================================================
#  KEYWORDS  (an article is kept if it matches a keyword or a scope)
#  Terms are matched case-insensitively as whole words; a space also
#  matches "-" or nothing ("spear phishing" = "spear-phishing" = "spearphishing").
#  A term starting with re: is a raw regular expression.
# =====================================================================
$KeywordDefs = [ordered]@{
    'APT'                    = @('re:apt\s?-?\d{1,3}', 'advanced persistent threat', 'apt group', 'apt groups', 'apt actor')
    'Nation-state'           = @('nation state', 'state sponsored', 'state backed', 'state-linked')
    'Espionage'              = @('espionage', 'cyberespionage', 'cyber espionage')
    'Campaign'               = @('campaign', 'campaigns')
    'Threat actor'           = @('threat actor', 'threat actors', 'threat group')
    'Zero-day'               = @('zero day', '0-day', 'zero days')
    'Actively exploited'     = @('actively exploited', 'exploited in the wild', 'in-the-wild exploitation', 'under active exploitation')
    'CVE'                    = @('re:cve-\d{4}-\d{4,7}')
    'Vulnerability'          = @('vulnerability', 'vulnerabilities', 'security flaw', 'flaw', 'flaws')
    'Exploit'                = @('exploit', 'exploits', 'exploitation', 'proof of concept')
    'Remote code execution'  = @('remote code execution', 'rce')
    'Privilege escalation'   = @('privilege escalation', 'elevation of privilege')
    'Ransomware'             = @('ransomware')
    'Extortion'              = @('extortion', 'data extortion')
    'Malware'                = @('malware')
    'Trojan'                 = @('trojan', 'trojanized')
    'Banking trojan'         = @('banking trojan', 'banking malware')
    'Infostealer'            = @('infostealer', 'info stealer', 'stealer', 'stealers')
    'Backdoor'               = @('backdoor', 'backdoors', 'backdoored')
    'Loader'                 = @('loader', 'malware loader', 'downloader', 'dropper')
    'RAT'                    = @('rat', 'remote access trojan')
    'Botnet'                 = @('botnet', 'botnets')
    'Wiper'                  = @('wiper', 'wiper malware')
    'Spyware'                = @('spyware', 'stalkerware')
    'Rootkit'                = @('rootkit', 'bootkit')
    'Cryptominer'            = @('cryptominer', 'cryptomining', 'cryptojacking', 'coinminer')
    'Phishing'               = @('phishing', 'smishing', 'quishing')
    'Spear phishing'         = @('spear phishing', 'spearphishing')
    'Social engineering'     = @('social engineering', 'clickfix', 'fake captcha', 'vishing')
    'Business email compromise' = @('business email compromise', 'bec')
    'Initial access'         = @('initial access', 'initial access broker')
    'Credential theft'       = @('credential theft', 'stolen credentials', 'credential harvesting', 'stolen passwords')
    'Credential dumping'     = @('credential dumping', 'mimikatz', 'lsass dump')
    'Account takeover'       = @('account takeover', 'session hijacking')
    'Brute force'            = @('brute force', 'password spraying', 'credential stuffing')
    'Lateral movement'       = @('lateral movement')
    'Persistence'            = @('persistence')
    'Defense evasion'        = @('defense evasion', 'evasion', 'edr bypass', 'edr killer', 'byovd')
    'DLL sideloading'        = @('dll sideloading', 'dll side loading', 'dll hijacking')
    'Process injection'      = @('process injection', 'process hollowing', 'reflective dll')
    'Fileless malware'       = @('fileless', 'in-memory malware')
    'Sandbox escape'         = @('sandbox escape')
    'Command and control'    = @('command and control', 'c2', 'c&c')
    'Webshell'               = @('webshell', 'web shell')
    'Exfiltration'           = @('exfiltration', 'exfiltrated', 'data theft')
    'Supply chain'           = @('supply chain')
    'Data breach'            = @('data breach', 'breach', 'breached')
    'Data leak'              = @('data leak', 'data leaks', 'leaked data', 'leak site')
    'Compromise'             = @('compromise', 'compromised')
    'Cyberattack'            = @('cyberattack', 'cyber attack', 'cyberattacks', 'hacked', 'hack')
    'DDoS'                   = @('ddos', 'denial of service')
    'Scam / Fraud'           = @('scam', 'scams', 'scammers', 'fraud', 'pig butchering')
    'Deepfake'               = @('deepfake', 'deepfakes')
    'Prompt injection'       = @('prompt injection', 'jailbreak')
}

# =====================================================================
#  SCOPES  (the chips at the top of the HTML report)
# =====================================================================
$CategoryDefs = @(
    @{ Id = 'vuln';       Name = 'CVE & Vulnerabilities';  Color = '#ef4444'; Terms = @('re:cve-\d{4}-\d{4,7}', 'vulnerability', 'vulnerabilities', 'security flaw', 'flaw', 'flaws', 'zero day', '0-day', 'patch tuesday', 'security update', 'security updates', 'out of band update', 'exploit', 'exploited', 'exploitation', 'remote code execution', 'rce', 'privilege escalation', 'proof of concept', 'poc', 'bug bounty', 'patched', 'unpatched') }
    @{ Id = 'exploited';  Name = 'Actively Exploited';     Color = '#f97316'; Terms = @('actively exploited', 'exploited in the wild', 'in-the-wild', 'under active exploitation', 'zero day', '0-day', 'known exploited', 'kev catalog', 'mass exploitation') }
    @{ Id = 'ransomware'; Name = 'Ransomware';             Color = '#e11d48'; Terms = @('ransomware', 'ransom note', 'ransom demand', 'double extortion', 'data extortion', 'leak site', 'raas', 'lockbit', 'akira', 'qilin', 'black basta', 'blackcat', 'alphv', 'clop', 'cl0p', 'rhysida', 'medusa ransomware', 'ransomhub', 'dragonforce', 'safepay', 'interlock', 'play ransomware', 'inc ransom', 'hunters international', 'scattered spider', 'shinyhunters', 'everest', 'sinobi', 'gunra') }
    @{ Id = 'malware';    Name = 'Malware';                Color = '#a855f7'; Terms = @('malware', 'trojan', 'infostealer', 'info stealer', 'stealer', 'loader', 'backdoor', 'rat', 'remote access trojan', 'botnet', 'worm', 'spyware', 'rootkit', 'bootkit', 'dropper', 'downloader', 'wiper', 'keylogger', 'banking trojan', 'cryptominer', 'coinminer', 'lumma', 'lummac2', 'redline', 'stealc', 'vidar', 'rhadamanthys', 'asyncrat', 'remcos', 'agent tesla', 'formbook', 'xloader', 'qakbot', 'emotet', 'icedid', 'latrodectus', 'socgholish', 'darkgate', 'xworm', 'njrat', 'quasar', 'amos', 'atomic stealer', 'mirai', 'cobalt strike', 'sliver') }
    @{ Id = 'apt';        Name = 'APT & Nation-State';     Color = '#3b82f6'; Terms = @('re:apt\s?-?\d{1,3}', 're:unc\d{3,4}', 're:storm-\d{4}', 're:ta\d{3}', 'advanced persistent threat', 'nation state', 'state sponsored', 'state backed', 'espionage', 'cyberespionage', 'lazarus', 'kimsuky', 'andariel', 'bluenoroff', 'famous chollima', 'scarcruft', 'sandworm', 'fancy bear', 'cozy bear', 'turla', 'gamaredon', 'midnight blizzard', 'forest blizzard', 'star blizzard', 'seashell blizzard', 'void blizzard', 'volt typhoon', 'salt typhoon', 'silk typhoon', 'flax typhoon', 'linen typhoon', 'violet typhoon', 'mustang panda', 'muddywater', 'oilrig', 'charming kitten', 'mint sandstorm', 'peach sandstorm', 'callisto', 'transparent tribe', 'sidewinder', 'patchwork', 'bitter apt', 'equation group') }
    @{ Id = 'phishing';   Name = 'Phishing & Fraud';       Color = '#eab308'; Terms = @('phishing', 'spear phishing', 'smishing', 'vishing', 'quishing', 'business email compromise', 'bec', 'social engineering', 'clickfix', 'filefix', 'fake captcha', 'credential harvesting', 'phishing kit', 'aitm', 'adversary in the middle', 'scam', 'scams', 'scammers', 'fraud', 'pig butchering', 're:impersonat\w*') }
    @{ Id = 'breach';     Name = 'Data Breach & Leaks';    Color = '#14b8a6'; Terms = @('data breach', 'breach', 'breached', 'data leak', 'leaked', 'exposed database', 'stolen data', 'customer data', 'personal information', 'personal data', 'pii', 'records exposed', 'hacked', 'cyberattack', 'cyber attack') }
    @{ Id = 'supply';     Name = 'Supply Chain';           Color = '#22c55e'; Terms = @('supply chain', 'malicious package', 'malicious packages', 'npm', 'pypi', 'rubygems', 'nuget', 'crates.io', 'open source package', 'dependency confusion', 'typosquat', 'typosquatting', 'github action', 'github actions', 'vs code extension', 'browser extension', 'trojanized', 'compromised update', 'msp') }
    @{ Id = 'cloud';      Name = 'Cloud & Identity';       Color = '#06b6d4'; Terms = @('cloud', 'aws', 'azure', 'entra', 'active directory', 'okta', 'oauth', 'mfa', 'multi factor', 'sso', 'saml', 'identity', 'iam', 'kubernetes', 'k8s', 'container', 'docker', 'saas', 'salesforce', 'microsoft 365', 'm365', 'google workspace', 's3 bucket', 'token theft', 'session token') }
    @{ Id = 'ai';         Name = 'AI Security';            Color = '#8b5cf6'; Terms = @('ai', 'artificial intelligence', 'llm', 'llms', 'large language model', 'genai', 'generative ai', 'prompt injection', 'jailbreak', 'chatgpt', 'copilot', 'ai agent', 'ai agents', 'agentic', 'mcp', 'model context protocol', 'deepfake', 'deepfakes') }
    @{ Id = 'ics';        Name = 'ICS / OT';               Color = '#f59e0b'; Terms = @('ics', 'scada', 'ot', 'operational technology', 'industrial control', 'plc', 'plcs', 'critical infrastructure', 'water utility', 'energy sector', 'modbus', 'hmi') }
    @{ Id = 'mobile';     Name = 'Mobile';                 Color = '#ec4899'; Terms = @('android', 'ios', 'iphone', 'ipad', 'mobile malware', 'smartphone', 'apk', 'google play', 'app store', 'pegasus') }
    @{ Id = 'advisory';   Name = 'Advisories';             Color = '#64748b'; Terms = @('cybersecurity advisory', 'joint advisory', 'security advisory', 'ics advisory', 'emergency directive', 'binding operational directive'); Sources = @('CISA Advisories', 'UK NCSC', 'CIS Advisories', 'SANS ISC') }
)

# =====================================================================
#  MITRE ATT&CK (Enterprise) - technique -> tactic -> indicator phrases
#  Phrases are deliberately specific to keep false positives low
#  (no single generic words like "find", "ls", "encoded", "attachment").
# =====================================================================
$TacticOrder = @('Reconnaissance', 'Resource Development', 'Initial Access', 'Execution', 'Persistence', 'Privilege Escalation', 'Defense Evasion', 'Credential Access', 'Discovery', 'Lateral Movement', 'Collection', 'Command and Control', 'Exfiltration', 'Impact')

$MitreDefs = @(
    # Reconnaissance
    @{ Id = 'T1595';     Tactic = 'Reconnaissance'; Name = 'Active Scanning'; Terms = @('mass scanning', 'scanning for vulnerable', 'vulnerability scanning', 'scanning activity', 'internet-wide scanning', 'exploitation attempts') }
    @{ Id = 'T1598';     Tactic = 'Reconnaissance'; Name = 'Phishing for Information'; Terms = @('phishing for information', 'reconnaissance emails', 'credential phishing survey') }
    # Resource Development
    @{ Id = 'T1583.001'; Tactic = 'Resource Development'; Name = 'Acquire Infrastructure: Domains'; Terms = @('lookalike domain', 'lookalike domains', 'typosquatted domain', 'typosquatted domains', 'newly registered domain', 'newly registered domains', 'bulletproof hosting') }
    @{ Id = 'T1584';     Tactic = 'Resource Development'; Name = 'Compromise Infrastructure'; Terms = @('compromised routers', 'operational relay box', 'orb network', 'orb networks', 'compromised wordpress sites', 'hijacked domains') }
    @{ Id = 'T1588';     Tactic = 'Resource Development'; Name = 'Obtain Capabilities'; Terms = @('malware as a service', 'maas', 'ransomware as a service', 'raas', 'initial access broker', 'initial access brokers', 'cobalt strike', 'sliver', 'brute ratel', 'havoc c2', 'mythic c2', 'exploit broker') }
    # Initial Access
    @{ Id = 'T1566';     Tactic = 'Initial Access'; Name = 'Phishing'; Terms = @('phishing', 'phishing email', 'phishing emails', 'phishing campaign', 'phishing lure', 'phishing lures') }
    @{ Id = 'T1566.001'; Tactic = 'Initial Access'; Name = 'Phishing: Spearphishing Attachment'; Terms = @('spear phishing attachment', 'malicious attachment', 'malicious attachments', 'weaponized document', 'malicious document', 'maldoc', 'phishing attachment', 'malicious lnk', 'lnk file', 'malicious iso') }
    @{ Id = 'T1566.002'; Tactic = 'Initial Access'; Name = 'Phishing: Spearphishing Link'; Terms = @('phishing link', 'phishing links', 'malicious link', 'malicious links', 'malicious url', 'phishing page', 'phishing pages', 'phishing kit', 'phishing kits') }
    @{ Id = 'T1566.003'; Tactic = 'Initial Access'; Name = 'Phishing: Spearphishing via Service'; Terms = @('linkedin messages', 'teams phishing', 'microsoft teams messages', 'whatsapp messages', 'telegram messages', 'fake job offers', 'fake recruiter') }
    @{ Id = 'T1566.004'; Tactic = 'Initial Access'; Name = 'Phishing: Spearphishing Voice'; Terms = @('vishing', 'voice phishing', 'callback phishing', 'help desk impersonation', 'helpdesk impersonation', 'help desk social engineering') }
    @{ Id = 'T1190';     Tactic = 'Initial Access'; Name = 'Exploit Public-Facing Application'; Terms = @('remote code execution', 'rce', 'sql injection', 'sqli', 'path traversal', 'directory traversal', 'command injection', 'authentication bypass', 'auth bypass', 'deserialization', 'unrestricted file upload', 'exploited in the wild', 'actively exploited', 'edge device', 'edge devices', 'vpn vulnerability', 'firewall vulnerability') }
    @{ Id = 'T1133';     Tactic = 'Initial Access'; Name = 'External Remote Services'; Terms = @('vpn access', 'vpn credentials', 'ssl vpn', 'exposed rdp', 'internet-facing rdp', 'citrix gateway', 'remote access vpn') }
    @{ Id = 'T1189';     Tactic = 'Initial Access'; Name = 'Drive-by Compromise'; Terms = @('drive by', 'drive-by download', 'watering hole', 'malvertising', 'seo poisoning', 'fake update', 'fake updates', 'fakeupdates', 'socgholish', 'compromised website', 'compromised websites') }
    @{ Id = 'T1195';     Tactic = 'Initial Access'; Name = 'Supply Chain Compromise'; Terms = @('supply chain attack', 'supply chain attacks', 'supply chain compromise', 'malicious package', 'malicious packages', 'malicious npm', 'malicious pypi', 'typosquatting', 'dependency confusion', 'compromised update', 'trojanized installer', 'trojanized update', 'poisoned github action') }
    @{ Id = 'T1199';     Tactic = 'Initial Access'; Name = 'Trusted Relationship'; Terms = @('managed service provider', 'msp compromise', 'third party vendor access', 'trusted relationship', 'via a third-party vendor') }
    @{ Id = 'T1078';     Tactic = 'Initial Access'; Name = 'Valid Accounts'; Terms = @('valid accounts', 'compromised credentials', 'stolen credentials', 'leaked credentials', 'compromised accounts', 'account takeover', 'legitimate credentials') }
    # Execution
    @{ Id = 'T1059.001'; Tactic = 'Execution'; Name = 'Command and Scripting Interpreter: PowerShell'; Terms = @('powershell', 'pwsh', 'powershell script', 'encoded powershell') }
    @{ Id = 'T1059.003'; Tactic = 'Execution'; Name = 'Command and Scripting Interpreter: Windows Command Shell'; Terms = @('cmd.exe', 'batch script', 'batch file', '.bat file') }
    @{ Id = 'T1059';     Tactic = 'Execution'; Name = 'Command and Scripting Interpreter'; Terms = @('vbscript', 'jscript', 'wscript', 'cscript', 'python script', 'bash script', 'shell script', 'shell commands', 'autoit', 'applescript', 'malicious javascript') }
    @{ Id = 'T1203';     Tactic = 'Execution'; Name = 'Exploitation for Client Execution'; Terms = @('browser exploit', 'chrome zero day', 'exploit kit', 'office exploit', 'malicious pdf', 'one-click exploit', 'zero click', 'zero-click exploit') }
    @{ Id = 'T1204';     Tactic = 'Execution'; Name = 'User Execution'; Terms = @('user execution', 'malicious macro', 'malicious macros', 'enable macros', 'enable content', 'fake installer', 'fake installers', 'trojanized installer') }
    @{ Id = 'T1204.004'; Tactic = 'Execution'; Name = 'User Execution: Malicious Copy and Paste'; Terms = @('clickfix', 'filefix', 'fake captcha', 'fake captchas', 'paste into the run dialog', 'copy and paste attack') }
    @{ Id = 'T1047';     Tactic = 'Execution'; Name = 'Windows Management Instrumentation'; Terms = @('wmi', 'wmic', 'windows management instrumentation') }
    @{ Id = 'T1053';     Tactic = 'Execution'; Name = 'Scheduled Task/Job'; Terms = @('scheduled task', 'scheduled tasks', 'schtasks', 'cron job', 'cron jobs', 'crontab', 'task scheduler') }
    @{ Id = 'T1569.002'; Tactic = 'Execution'; Name = 'System Services: Service Execution'; Terms = @('psexec', 'paexec', 'remcom', 'service execution') }
    # Persistence
    @{ Id = 'T1547.001'; Tactic = 'Persistence'; Name = 'Boot or Logon Autostart: Registry Run Keys / Startup Folder'; Terms = @('run key', 'run keys', 'registry run', 'startup folder', 'currentversion\run', 'autorun entry') }
    @{ Id = 'T1543';     Tactic = 'Persistence'; Name = 'Create or Modify System Process'; Terms = @('malicious service', 'new service', 'windows service', 'systemd service', 'launch daemon', 'launchdaemon', 'launch agent', 'launchagent', 'sc create') }
    @{ Id = 'T1505.003'; Tactic = 'Persistence'; Name = 'Server Software Component: Web Shell'; Terms = @('web shell', 'webshell', 'web shells', 'webshells', 'china chopper', 'godzilla webshell') }
    @{ Id = 'T1136';     Tactic = 'Persistence'; Name = 'Create Account'; Terms = @('rogue admin account', 'backdoor account', 'created a new account', 'new local admin', 'new administrator account') }
    @{ Id = 'T1098';     Tactic = 'Persistence'; Name = 'Account Manipulation'; Terms = @('account manipulation', 'added to domain admins', 'registered a new mfa device', 'added mfa device', 'ssh authorized_keys', 'authorized_keys') }
    @{ Id = 'T1176';     Tactic = 'Persistence'; Name = 'Software Extensions: Browser Extensions'; Terms = @('malicious extension', 'malicious extensions', 'malicious browser extension', 'malicious chrome extension', 'rogue extension') }
    @{ Id = 'T1574';     Tactic = 'Persistence'; Name = 'Hijack Execution Flow'; Terms = @('dll hijacking', 'dll side loading', 'dll sideloading', 'sideloading', 'side loading', 'search order hijacking', 'dll search order', 'path interception') }
    # Privilege Escalation
    @{ Id = 'T1068';     Tactic = 'Privilege Escalation'; Name = 'Exploitation for Privilege Escalation'; Terms = @('privilege escalation', 'local privilege escalation', 'lpe', 'elevation of privilege', 'kernel exploit', 'byovd', 'bring your own vulnerable driver', 'vulnerable driver') }
    @{ Id = 'T1548.002'; Tactic = 'Privilege Escalation'; Name = 'Abuse Elevation Control: Bypass UAC'; Terms = @('uac bypass', 'bypass uac', 'user account control bypass') }
    @{ Id = 'T1055';     Tactic = 'Privilege Escalation'; Name = 'Process Injection'; Terms = @('process injection', 'dll injection', 'process hollowing', 'thread hijacking', 'apc injection', 'early bird injection', 'process doppelganging', 'code injection', 'injects into') }
    # Defense Evasion
    @{ Id = 'T1027';     Tactic = 'Defense Evasion'; Name = 'Obfuscated Files or Information'; Terms = @('obfuscation', 'obfuscated', 'packed malware', 'packed payload', 'packer', 'crypter', 'steganography', 'html smuggling', 'encrypted payload', 'base64 encoded payload', 'string encryption') }
    @{ Id = 'T1140';     Tactic = 'Defense Evasion'; Name = 'Deobfuscate/Decode Files or Information'; Terms = @('deobfuscates', 'decodes the payload', 'decrypts the payload', 'xor decrypt', 'decrypted in memory') }
    @{ Id = 'T1036';     Tactic = 'Defense Evasion'; Name = 'Masquerading'; Terms = @('masquerading', 'masquerade', 'masquerades as', 'disguised as', 'double extension', 'right to left override', 'fake software', 'impersonates legitimate') }
    @{ Id = 'T1218';     Tactic = 'Defense Evasion'; Name = 'System Binary Proxy Execution'; Terms = @('rundll32', 'regsvr32', 'mshta', 'msiexec', 'installutil', 'lolbin', 'lolbins', 'lolbas', 'living off the land') }
    @{ Id = 'T1562';     Tactic = 'Defense Evasion'; Name = 'Impair Defenses'; Terms = @('disable antivirus', 'disable defender', 'disables microsoft defender', 'edr killer', 'av killer', 'edr evasion', 'edr bypass', 'tamper protection', 'disable security tools', 'impair defenses', 'byovd', 'vulnerable driver', 'disable logging') }
    @{ Id = 'T1070';     Tactic = 'Defense Evasion'; Name = 'Indicator Removal'; Terms = @('clear logs', 'cleared logs', 'clear event logs', 'cleared event logs', 'wevtutil', 'log deletion', 'deletes logs', 'anti forensics', 'anti-forensic', 'timestomp', 'timestomping') }
    @{ Id = 'T1620';     Tactic = 'Defense Evasion'; Name = 'Reflective Code Loading'; Terms = @('reflective loading', 'reflective dll', 'reflectively loaded', 'reflectively loads', 'in-memory execution', 'fileless') }
    @{ Id = 'T1497';     Tactic = 'Defense Evasion'; Name = 'Virtualization/Sandbox Evasion'; Terms = @('sandbox evasion', 'anti sandbox', 'anti vm', 'anti analysis', 'anti debugging', 'vm detection', 'sandbox detection', 'detects virtual machines') }
    @{ Id = 'T1553.002'; Tactic = 'Defense Evasion'; Name = 'Subvert Trust Controls: Code Signing'; Terms = @('stolen certificate', 'stolen certificates', 'signed malware', 'code signing certificate', 'code signing certificates', 'abused certificate', 'validly signed') }
    @{ Id = 'T1112';     Tactic = 'Defense Evasion'; Name = 'Modify Registry'; Terms = @('modify registry', 'modifies the registry', 'registry modification', 'reg add') }
    # Credential Access
    @{ Id = 'T1003';     Tactic = 'Credential Access'; Name = 'OS Credential Dumping'; Terms = @('credential dumping', 'mimikatz', 'lsass', 'dcsync', 'ntds.dit', 'sam hive', 'secretsdump', 'sekurlsa', 'procdump', 'nanodump') }
    @{ Id = 'T1555';     Tactic = 'Credential Access'; Name = 'Credentials from Password Stores'; Terms = @('browser passwords', 'saved passwords', 'stored passwords', 'browser credentials', 'password stores', 'windows credential manager', 'keychain') }
    @{ Id = 'T1539';     Tactic = 'Credential Access'; Name = 'Steal Web Session Cookie'; Terms = @('session cookie', 'session cookies', 'cookie theft', 'stolen cookies', 'steals cookies', 'session hijacking', 'pass the cookie') }
    @{ Id = 'T1110';     Tactic = 'Credential Access'; Name = 'Brute Force'; Terms = @('brute force', 'password spraying', 'password spray', 'credential stuffing', 'dictionary attack') }
    @{ Id = 'T1557';     Tactic = 'Credential Access'; Name = 'Adversary-in-the-Middle'; Terms = @('adversary in the middle', 'aitm', 'man in the middle', 'mitm', 'evilginx', 'reverse proxy phishing', 'llmnr poisoning', 'responder') }
    @{ Id = 'T1558';     Tactic = 'Credential Access'; Name = 'Steal or Forge Kerberos Tickets'; Terms = @('kerberoasting', 'kerberoast', 'golden ticket', 'silver ticket', 'as-rep roasting', 'asreproast') }
    @{ Id = 'T1621';     Tactic = 'Credential Access'; Name = 'Multi-Factor Authentication Request Generation'; Terms = @('mfa fatigue', 'mfa bombing', 'push bombing', 'mfa spamming', 'mfa prompt bombing') }
    @{ Id = 'T1528';     Tactic = 'Credential Access'; Name = 'Steal Application Access Token'; Terms = @('oauth token', 'oauth tokens', 'access token theft', 'token theft', 'consent phishing', 'illicit consent', 'device code phishing', 'stolen tokens') }
    @{ Id = 'T1056';     Tactic = 'Credential Access'; Name = 'Input Capture'; Terms = @('keylogger', 'keyloggers', 'keylogging', 'keystroke logging', 'form grabbing', 'formgrabber') }
    @{ Id = 'T1552';     Tactic = 'Credential Access'; Name = 'Unsecured Credentials'; Terms = @('hardcoded credentials', 'hard coded credentials', 'exposed api keys', 'leaked secrets', 'exposed secrets', 'plaintext credentials', 'exposed .env', 'cloud credentials from') }
    # Discovery
    @{ Id = 'T1082';     Tactic = 'Discovery'; Name = 'System Information Discovery'; Terms = @('systeminfo', 'system information discovery', 'collects system information', 'gathers system information', 'host fingerprinting', 'fingerprints the system') }
    @{ Id = 'T1083';     Tactic = 'Discovery'; Name = 'File and Directory Discovery'; Terms = @('file and directory discovery', 'enumerates files', 'file enumeration', 'directory listing', 'searches for files') }
    @{ Id = 'T1087';     Tactic = 'Discovery'; Name = 'Account Discovery'; Terms = @('account discovery', 'net user', 'net group', 'user enumeration', 'enumerate users', 'enumerates users') }
    @{ Id = 'T1033';     Tactic = 'Discovery'; Name = 'System Owner/User Discovery'; Terms = @('whoami', 'system owner discovery', 'current user discovery') }
    @{ Id = 'T1018';     Tactic = 'Discovery'; Name = 'Remote System Discovery'; Terms = @('remote system discovery', 'net view', 'ping sweep', 'advanced ip scanner', 'softperfect', 'netscan', 'network scanning', 'host discovery') }
    @{ Id = 'T1046';     Tactic = 'Discovery'; Name = 'Network Service Discovery'; Terms = @('port scan', 'port scanning', 'port scanner', 'nmap', 'masscan', 'network service discovery') }
    @{ Id = 'T1482';     Tactic = 'Discovery'; Name = 'Domain Trust Discovery'; Terms = @('adfind', 'bloodhound', 'sharphound', 'domain trust', 'domain trusts', 'nltest') }
    @{ Id = 'T1016';     Tactic = 'Discovery'; Name = 'System Network Configuration Discovery'; Terms = @('ipconfig', 'ifconfig', 'network configuration discovery', 'arp -a', 'route print') }
    @{ Id = 'T1057';     Tactic = 'Discovery'; Name = 'Process Discovery'; Terms = @('tasklist', 'process discovery', 'enumerates running processes', 'running processes list') }
    @{ Id = 'T1518.001'; Tactic = 'Discovery'; Name = 'Security Software Discovery'; Terms = @('security software discovery', 'checks for antivirus', 'enumerates security products', 'installed security products', 'checks for edr') }
    # Lateral Movement
    @{ Id = 'T1021';     Tactic = 'Lateral Movement'; Name = 'Remote Services'; Terms = @('rdp', 'remote desktop protocol', 'over smb', 'via smb', 'smb shares', 'smb lateral', 'admin shares', 'admin$', 'winrm', 'ssh lateral', 'remote services', 'vnc') }
    @{ Id = 'T1570';     Tactic = 'Lateral Movement'; Name = 'Lateral Tool Transfer'; Terms = @('lateral tool transfer', 'copied to remote hosts', 'pushed via gpo', 'group policy deployment', 'deployed via group policy') }
    @{ Id = 'T1550';     Tactic = 'Lateral Movement'; Name = 'Use Alternate Authentication Material'; Terms = @('pass the hash', 'pass-the-hash', 'pass the ticket', 'pass-the-ticket', 'overpass the hash') }
    # Collection
    @{ Id = 'T1560';     Tactic = 'Collection'; Name = 'Archive Collected Data'; Terms = @('archive collected data', 'compressed for exfiltration', 'archived for exfiltration', 'staged and compressed', 'staging data for exfiltration') }
    @{ Id = 'T1113';     Tactic = 'Collection'; Name = 'Screen Capture'; Terms = @('screen capture', 'takes screenshots', 'captures screenshots', 'capture screenshots', 'screenshot capture') }
    @{ Id = 'T1005';     Tactic = 'Collection'; Name = 'Data from Local System'; Terms = @('data from local system', 'harvests files', 'steals files', 'collects documents', 'file grabber', 'file stealer') }
    @{ Id = 'T1114';     Tactic = 'Collection'; Name = 'Email Collection'; Terms = @('email collection', 'mailbox access', 'inbox rules', 'inbox rule', 'email forwarding rule', 'mail forwarding rules', 'exchange mailboxes') }
    @{ Id = 'T1115';     Tactic = 'Collection'; Name = 'Clipboard Data'; Terms = @('clipboard', 'clipper', 'clipper malware', 'clipboard hijacking') }
    # Command and Control
    @{ Id = 'T1071';     Tactic = 'Command and Control'; Name = 'Application Layer Protocol'; Terms = @('command and control', 'c2', 'c&c', 'c2 server', 'c2 servers', 'c2 channel', 'beacon', 'beacons', 'beaconing', 'http c2') }
    @{ Id = 'T1071.004'; Tactic = 'Command and Control'; Name = 'Application Layer Protocol: DNS'; Terms = @('dns tunneling', 'dns tunnelling', 'dns c2', 'dns-based c2', 'dns over https c2') }
    @{ Id = 'T1105';     Tactic = 'Command and Control'; Name = 'Ingress Tool Transfer'; Terms = @('downloads additional payloads', 'download additional payloads', 'second stage payload', 'next stage payload', 'final payload', 'dropper', 'downloader', 'loader', 'stager', 'certutil', 'bitsadmin') }
    @{ Id = 'T1219';     Tactic = 'Command and Control'; Name = 'Remote Access Tools'; Terms = @('anydesk', 'teamviewer', 'screenconnect', 'connectwise', 'atera', 'splashtop', 'netsupport', 'simplehelp', 'meshcentral', 'meshagent', 'rustdesk', 'rmm tool', 'rmm tools', 'remote monitoring and management') }
    @{ Id = 'T1572';     Tactic = 'Command and Control'; Name = 'Protocol Tunneling'; Terms = @('ngrok', 'cloudflared', 'cloudflare tunnel', 'cloudflare tunnels', 'chisel', 'plink', 'ssh tunnel', 'ssh tunneling', 'protocol tunneling', 'tunneling tool') }
    @{ Id = 'T1090';     Tactic = 'Command and Control'; Name = 'Proxy'; Terms = @('socks proxy', 'socks5', 'residential proxy', 'residential proxies', 'proxy botnet', 'proxy network', 'operational relay box', 'orb network') }
    @{ Id = 'T1102';     Tactic = 'Command and Control'; Name = 'Web Service'; Terms = @('telegram bot', 'telegram api', 'discord webhook', 'dead drop resolver', 'google sheets c2', 'google drive for c2', 'dropbox api', 'pastebin', 'legitimate cloud services for c2') }
    @{ Id = 'T1568';     Tactic = 'Command and Control'; Name = 'Dynamic Resolution'; Terms = @('domain generation algorithm', 'dga', 'fast flux', 'fast-flux') }
    @{ Id = 'T1573';     Tactic = 'Command and Control'; Name = 'Encrypted Channel'; Terms = @('encrypted channel', 'encrypted c2', 'encrypted communication', 'encrypted communications', 'custom encryption for c2') }
    # Exfiltration
    @{ Id = 'T1041';     Tactic = 'Exfiltration'; Name = 'Exfiltration Over C2 Channel'; Terms = @('exfiltration over c2', 'exfiltrated over the c2', 'sends stolen data to the c2', 'exfiltrates data to the c2', 'sent to the c2 server') }
    @{ Id = 'T1567';     Tactic = 'Exfiltration'; Name = 'Exfiltration Over Web Service'; Terms = @('rclone', 'mega.nz', 'megasync', 'exfiltration to cloud storage', 'exfiltrated to cloud storage', 'transfer.sh', 'gofile', 'exfiltration over web service', 'restic') }
    @{ Id = 'T1048';     Tactic = 'Exfiltration'; Name = 'Exfiltration Over Alternative Protocol'; Terms = @('ftp exfiltration', 'exfiltrated via ftp', 'winscp', 'filezilla', 'exfiltration over alternative protocol', 'sftp exfiltration') }
    @{ Id = 'T1020';     Tactic = 'Exfiltration'; Name = 'Automated Exfiltration'; Terms = @('automated exfiltration', 'exmatter', 'stealbit') }
    # Impact
    @{ Id = 'T1486';     Tactic = 'Impact'; Name = 'Data Encrypted for Impact'; Terms = @('ransomware', 'encrypted files', 'encrypts files', 'file encryption', 'ransom note', 'encryptor', 'locker') }
    @{ Id = 'T1490';     Tactic = 'Impact'; Name = 'Inhibit System Recovery'; Terms = @('shadow copies', 'shadow copy', 'vssadmin', 'wbadmin', 'bcdedit', 'inhibit system recovery', 'deletes backups', 'delete backups', 'deleted backups') }
    @{ Id = 'T1485';     Tactic = 'Impact'; Name = 'Data Destruction'; Terms = @('wiper', 'wipers', 'data destruction', 'wipes data', 'destructive malware', 'disk wiper') }
    @{ Id = 'T1489';     Tactic = 'Impact'; Name = 'Service Stop'; Terms = @('stops services', 'service stop', 'terminates services', 'kills services', 'stop security services') }
    @{ Id = 'T1498';     Tactic = 'Impact'; Name = 'Network Denial of Service'; Terms = @('ddos', 'distributed denial of service', 'denial of service attack', 'denial of service attacks', 'ddos attack', 'ddos attacks') }
    @{ Id = 'T1491';     Tactic = 'Impact'; Name = 'Defacement'; Terms = @('defacement', 'defaced', 'website defacement') }
    @{ Id = 'T1496';     Tactic = 'Impact'; Name = 'Resource Hijacking'; Terms = @('cryptomining', 'cryptominer', 'cryptojacking', 'coinminer', 'xmrig', 'monero miner', 'proxyjacking') }
    @{ Id = 'T1657';     Tactic = 'Impact'; Name = 'Financial Theft'; Terms = @('business email compromise', 'bec', 'crypto theft', 'cryptocurrency theft', 'stole cryptocurrency', 'crypto heist', 'wallet drainer', 'drained wallets', 'wire fraud', 'financial theft') }
)

# =====================================================================
#  HELPERS
# =====================================================================
function New-TermRegex {
    param([string[]]$Terms)
    $parts = foreach ($t in $Terms) {
        if ($t.StartsWith('re:')) { $t.Substring(3) }
        else { ([regex]::Escape($t)) -replace '\\ ', '[\s\-]?' }
    }
    $pattern = '(?<![A-Za-z0-9_])(?:' + ($parts -join '|') + ')(?![A-Za-z0-9_])'
    return New-Object System.Text.RegularExpressions.Regex($pattern, ([System.Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant'))
}

function Get-NodeText {
    param($Node)
    if ($null -eq $Node) { return '' }
    if ($Node -is [string]) { return $Node }
    if ($Node -is [System.Xml.XmlNode]) { return $Node.InnerText }
    if ($Node -is [System.Collections.IEnumerable]) {
        return (@($Node | ForEach-Object { Get-NodeText $_ }) -join ' ')
    }
    return [string]$Node
}

function ConvertTo-PlainText {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return '' }
    $t = [System.Net.WebUtility]::HtmlDecode($Text)
    $t = $t -replace '(?is)<(script|style)[^>]*>.*?</\1>', ' '
    $t = $t -replace '<[^>]+>', ' '
    $t = [System.Net.WebUtility]::HtmlDecode($t)
    $t = $t -replace '\s+', ' '
    return $t.Trim()
}

function Get-Snippet {
    param([string]$Text, [int]$Max = 320)
    if (-not $Text) { return '' }
    if ($Text.Length -le $Max) { return $Text }
    $cut = $Text.Substring(0, $Max)
    $sp = $cut.LastIndexOf(' ')
    if ($sp -gt 200) { $cut = $cut.Substring(0, $sp) }
    return $cut.TrimEnd(' ', ',', '.', ';', ':') + '...'
}

function ConvertTo-FeedDate {
    param($Value)
    $s = (Get-NodeText $Value)
    if ($s) { $s = $s.Trim() }
    if (-not $s) { return $null }
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $styles = [Globalization.DateTimeStyles]::AllowWhiteSpaces -bor [Globalization.DateTimeStyles]::AssumeUniversal
    $dto = [DateTimeOffset]::MinValue
    if ([DateTimeOffset]::TryParse($s, $inv, $styles, [ref]$dto)) { return $dto.LocalDateTime }
    # RFC-822 time zones / "+0000" offsets / weekday mismatches
    $t = $s -replace '^[A-Za-z]{3,9},?\s+', ''
    $t = $t -replace '\s+(GMT|UTC|UT|Z)$', ' +00:00'
    $zones = @{ 'EST' = '-05:00'; 'EDT' = '-04:00'; 'CST' = '-06:00'; 'CDT' = '-05:00'; 'MST' = '-07:00'; 'MDT' = '-06:00'; 'PST' = '-08:00'; 'PDT' = '-07:00'; 'CET' = '+01:00'; 'CEST' = '+02:00'; 'BST' = '+01:00'; 'IST' = '+05:30'; 'JST' = '+09:00' }
    foreach ($z in $zones.Keys) { $t = $t -replace ('\s+' + $z + '$'), (' ' + $zones[$z]) }
    $t = $t -replace '([+-]\d{2})(\d{2})$', '$1:$2'
    if ([DateTimeOffset]::TryParse($t, $inv, $styles, [ref]$dto)) { return $dto.LocalDateTime }
    return $null
}

function ConvertFrom-CsvDate {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    $d = [datetime]::MinValue
    $formats = [string[]]@('yyyy-MM-dd HH:mm', 'yyyy-MM-dd HH:mm:ss', 'yyyy-MM-dd')
    if ([datetime]::TryParseExact($Value.Trim(), $formats, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$d)) { return $d }
    if ([datetime]::TryParse($Value, [Globalization.CultureInfo]::CurrentCulture, [Globalization.DateTimeStyles]::None, [ref]$d)) { return $d }
    if ([datetime]::TryParse($Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$d)) { return $d }
    return $null
}

function Get-ItemDate {
    param($Item)
    foreach ($n in @('pubDate', 'published', 'updated', 'date', 'issued', 'modified')) {
        $v = $null
        try { $v = $Item.$n } catch { }
        if ($v) {
            $d = ConvertTo-FeedDate $v
            if ($d) { return $d }
        }
    }
    return $null
}

function Test-ArticleUrl {
    param([string]$Url, [string]$FeedUrl)
    if ([string]::IsNullOrWhiteSpace($Url)) { return $false }
    $u = $Url.Trim()
    if ($u -notmatch '^https?://') { return $false }
    if ($u -eq $FeedUrl) { return $false }
    if ($u -match '(\.xml|/feed/?|/rss/?|/atom/?)$') { return $false }
    if ($u -match '/feeds/|#comments|/comments/?$') { return $false }
    return $true
}

function Get-ItemLink {
    param($Item, [string]$FeedUrl)
    $feedUri = [System.Uri]$FeedUrl
    $base = $feedUri.Scheme + '://' + $feedUri.Host
    $cands = New-Object System.Collections.Generic.List[string]

    $orig = $null
    try { $orig = $Item.origLink } catch { }
    if ($orig) { $cands.Add((Get-NodeText $orig)) }

    $links = $null
    try { $links = $Item.link } catch { }
    foreach ($l in @($links)) {
        if ($null -eq $l) { continue }
        if ($l -is [string]) { $cands.Add($l); continue }
        if ($l -is [System.Xml.XmlElement]) {
            $rel = $l.GetAttribute('rel')
            $href = $l.GetAttribute('href')
            if ($href) {
                if (-not $rel -or $rel -eq 'alternate') { $cands.Add($href) }
            } elseif ($l.InnerText) {
                $cands.Add($l.InnerText)
            }
        }
    }
    foreach ($n in @('guid', 'id', 'url')) {
        $v = $null
        try { $v = $Item.$n } catch { }
        if ($v) { $cands.Add((Get-NodeText $v)) }
    }

    foreach ($c in $cands) {
        if (-not $c) { continue }
        $u = $c.Trim()
        if ($u.StartsWith('//')) { $u = $feedUri.Scheme + ':' + $u }
        elseif ($u.StartsWith('/')) { $u = $base + $u }
        elseif ($u -match '^\?p=') { $u = $base + '/' + $u }
        if (Test-ArticleUrl $u $FeedUrl) { return $u }
    }

    # CISA: build the advisory URL from its ID
    if ($FeedUrl -match 'cisa\.gov') {
        foreach ($c in $cands) {
            if ($c -match '((?:AA|ICSA|ICSMA|ICS-ALERT|AR)-?\d{2}-\d{3}[A-Z]?(?:-\d{2})?)') {
                return 'https://www.cisa.gov/news-events/cybersecurity-advisories/' + $matches[1].ToLower()
            }
        }
    }

    # Last resort: first link in the body that points to the same site
    $body = (Get-NodeText $Item.description) + ' ' + (Get-NodeText $Item.content) + ' ' + (Get-NodeText $Item.encoded)
    $hostRx = [regex]::Escape(($feedUri.Host -replace '^(www|feeds|blog)\.', ''))
    $m = [regex]::Match($body, 'href=["''](https?://[^"'']*' + $hostRx + '[^"'']*)["'']', 'IgnoreCase')
    if ($m.Success -and (Test-ArticleUrl $m.Groups[1].Value $FeedUrl)) { return $m.Groups[1].Value }

    return $null
}

function Get-LinkKey {
    param([string]$Url)
    if ([string]::IsNullOrWhiteSpace($Url)) { return '' }
    $u = $Url.Trim()
    $u = $u -replace '#.*$', ''
    $u = $u -replace '([?&])(utm_[^=&]+|fbclid|gclid|ref|source|rss)=[^&]*', '$1'
    $u = $u -replace '&{2,}', '&'
    $u = $u -replace '\?&', '?'
    $u = $u -replace '[?&]+$', ''
    $u = $u -replace '/+$', ''
    $u = $u -replace '^http://', 'https://'
    $u = $u -replace '^https://www\.', 'https://'
    return $u.ToLowerInvariant()
}

function Get-ResponseText {
    param($Response)
    $s = $null
    try {
        $ms = $Response.RawContentStream
        if ($ms -and $ms.Length -gt 0) {
            $bytes = $ms.ToArray()
            $enc = [System.Text.Encoding]::UTF8
            $head = [System.Text.Encoding]::ASCII.GetString($bytes, 0, [Math]::Min(400, $bytes.Length))
            if ($head -match 'encoding=["'']([A-Za-z0-9_\-]+)["'']') {
                try { $enc = [System.Text.Encoding]::GetEncoding($matches[1]) } catch { }
            }
            $s = $enc.GetString($bytes)
        }
    } catch { }
    if (-not $s) { $s = [string]$Response.Content }
    return $s.TrimStart([char]0xFEFF, [char]0x20, [char]0x09, [char]0x0D, [char]0x0A)
}

function Get-Matches {
    # Returns the names of the definitions whose regex matches the text
    param([string]$Text, $Compiled)
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($c in $Compiled) {
        if ($c.Regex.IsMatch($Text)) { $out.Add($c.Key) }
    }
    return , $out
}

# Pre-compile every regex once
$KeywordRx = foreach ($k in $KeywordDefs.Keys) { [pscustomobject]@{ Key = $k; Regex = (New-TermRegex $KeywordDefs[$k]) } }
$CategoryRx = foreach ($c in $CategoryDefs) { [pscustomobject]@{ Key = $c.Id; Regex = (New-TermRegex $c.Terms) } }
$MitreRx = foreach ($m in $MitreDefs) { [pscustomobject]@{ Key = $m.Id; Regex = (New-TermRegex $m.Terms) } }
$CveRx = New-Object System.Text.RegularExpressions.Regex('CVE-\d{4}-\d{4,7}', 'IgnoreCase')
$AdvisorySources = @(($CategoryDefs | Where-Object { $_.Id -eq 'advisory' }).Sources)
$CategoryNameToId = @{}
foreach ($c in $CategoryDefs) { $CategoryNameToId[$c.Name] = $c.Id }
$MitreMeta = @{}
foreach ($m in $MitreDefs) { $MitreMeta[$m.Id] = [ordered]@{ n = $m.Name; t = $m.Tactic } }
$FeedNameByUrl = @{}
foreach ($f in $Feeds) { $FeedNameByUrl[$f.Url] = $f.Name }

function Get-ArticleTags {
    param([string]$Title, [string]$Body, [string]$Source)
    $full = $Title + ' ' + $Body
    $kw = Get-Matches $full $KeywordRx
    $cats = Get-Matches $full $CategoryRx
    if ($AdvisorySources -contains $Source -and -not $cats.Contains('advisory')) { $cats.Add('advisory') }
    $cves = @($CveRx.Matches($full) | ForEach-Object { $_.Value.ToUpperInvariant() } | Select-Object -Unique)
    if ($cves.Count -gt 0 -and -not $cats.Contains('vuln')) { $cats.Add('vuln') }
    $kevHit = @($cves | Where-Object { $KevMap.ContainsKey($_) })
    if ($kevHit.Count -gt 0 -and -not $cats.Contains('exploited')) { $cats.Add('exploited') }
    $mitre = Get-Matches $full $MitreRx
    return [pscustomobject]@{
        Keywords   = [string[]]$kw.ToArray()
        Categories = [string[]]$cats.ToArray()
        Mitre      = [string[]]$mitre.ToArray()
        CVEs       = [string[]]$cves
    }
}

# =====================================================================
#  START
# =====================================================================
Clear-Host
Write-Host ''
Write-Host '   ____        _     _ _              __  __' -ForegroundColor Cyan
Write-Host '  / ___|  ___ | | __| (_) ___ _ __    \ \/ /' -ForegroundColor Cyan
Write-Host '  \___ \ / _ \| |/ _` | |/ _ \ ''__|____\  / ' -ForegroundColor Cyan
Write-Host '   ___) | (_) | | (_| | |  __/ | |_____/  \ ' -ForegroundColor Cyan
Write-Host '  |____/ \___/|_|\__,_|_|\___|_|      /_/\_\' -ForegroundColor Cyan
Write-Host '        Threat Intelligence Feed Monitor' -ForegroundColor DarkCyan
Write-Host ''

# --- How many days back? ---
$Days = 7
while ($true) {
    $in = Read-Host 'How many days back should Soldier-X search? (1-365, Enter = 7)'
    if ([string]::IsNullOrWhiteSpace($in)) { $Days = 7; break }
    $n = 0
    if ([int]::TryParse($in.Trim(), [ref]$n) -and $n -ge 1 -and $n -le 365) { $Days = $n; break }
    Write-Host '  Please enter a whole number between 1 and 365.' -ForegroundColor Red
}
$Cutoff = (Get-Date).AddDays(-$Days)
$VulnDays = [Math]::Min($Days, 30)   # NVD tab in the report (kept small to stay fast)
Write-Host ("  -> Searching articles published since {0:yyyy-MM-dd HH:mm} (last {1} day(s))" -f $Cutoff, $Days) -ForegroundColor Green
Write-Host ''

# --- Previous report for de-duplication ---
$ExistingLinks = @{}
$PreviousCsvPath = $null
$TrackNewLinks = $false
$answer = Read-Host 'Load a previous Soldier-X CSV to skip articles you already have? (Y/N)'
if ($answer -match '^[Yy]') {
    $TrackNewLinks = $true
    Write-Host '  Full path of the previous CSV (you can drag the file into this window):' -ForegroundColor Cyan
    Write-Host '  Example: C:\Users\YourName\Desktop\Soldier-X_Report_2026-01-11_10-30.csv' -ForegroundColor DarkGray
    $PreviousCsvPath = (Read-Host '  CSV path').Trim().Trim('"').Trim("'")
    if ($PreviousCsvPath -and (Test-Path -LiteralPath $PreviousCsvPath)) {
        try {
            $PreviousData = @(Import-Csv -LiteralPath $PreviousCsvPath -Encoding UTF8)
            foreach ($row in $PreviousData) {
                $key = Get-LinkKey $row.Link
                if ($key) { $ExistingLinks[$key] = $true }
            }
            Write-Host ("  Loaded {0} known links." -f $ExistingLinks.Count) -ForegroundColor Green
        } catch {
            Write-Host ("  Could not read the CSV: {0}. Continuing without it." -f $_.Exception.Message) -ForegroundColor Red
            $PreviousCsvPath = $null; $TrackNewLinks = $false; $ExistingLinks = @{}
        }
    } else {
        Write-Host '  File not found. Continuing without de-duplication.' -ForegroundColor Red
        $PreviousCsvPath = $null; $TrackNewLinks = $false
    }
}
Write-Host ''

# --- CISA KEV catalog ---
$KevMap = @{}
$KevRecent = New-Object System.Collections.Generic.List[object]
Write-Host '[*] Loading CISA Known Exploited Vulnerabilities catalog...' -ForegroundColor Cyan -NoNewline
try {
    $kev = Invoke-RestMethod -Uri $KevUrl -UseBasicParsing -TimeoutSec 60 -UserAgent $UserAgents[0] -ErrorAction Stop
    foreach ($v in $kev.vulnerabilities) {
        $KevMap[[string]$v.cveID] = $true
        $added = ConvertFrom-CsvDate ([string]$v.dateAdded)
        if ($added -and $added -ge $Cutoff.Date) {
            $KevRecent.Add([pscustomobject][ordered]@{
                id = [string]$v.cveID; vendor = [string]$v.vendorProject; product = [string]$v.product
                name = [string]$v.vulnerabilityName; added = [string]$v.dateAdded; due = [string]$v.dueDate
                ransomware = [string]$v.knownRansomwareCampaignUse; desc = [string]$v.shortDescription
            })
        }
    }
    Write-Host (" {0} CVEs, {1} added in the last {2} day(s)" -f $KevMap.Count, $KevRecent.Count, $Days) -ForegroundColor Green
} catch {
    Write-Host (" unavailable ({0})" -f $_.Exception.Message) -ForegroundColor DarkYellow
}

# =====================================================================
#  SCAN FEEDS
# =====================================================================
Write-Host ''
Write-Host ("[*] Scanning {0} feeds..." -f $Feeds.Count) -ForegroundColor Cyan
$Results = New-Object System.Collections.Generic.List[object]
$SeenThisRun = @{}
$FeedStatus = New-Object System.Collections.Generic.List[object]
$NewLinksCount = 0
$DuplicatesSkipped = 0
$idx = 0

foreach ($feed in $Feeds) {
    $idx++
    $st = [ordered]@{ name = $feed.Name; url = $feed.Url; status = 'OK'; items = 0; inWindow = 0; matched = 0; msg = '' }
    Write-Host ("  [{0,2}/{1}] {2,-24}" -f $idx, $Feeds.Count, $feed.Name) -NoNewline -ForegroundColor Gray

    $resp = $null
    $lastErr = ''
    foreach ($ua in $UserAgents) {
        try {
            $resp = Invoke-WebRequest -Uri $feed.Url -UseBasicParsing -TimeoutSec 25 -UserAgent $ua -Headers @{
                'Accept'          = 'application/rss+xml, application/atom+xml, application/xml;q=0.9, text/xml;q=0.8, */*;q=0.5'
                'Accept-Language' = 'en-US,en;q=0.9'
            } -ErrorAction Stop
            break
        } catch {
            $lastErr = $_.Exception.Message
            if ($lastErr -match '\(404\)|\(410\)|\(401\)|could not be resolved|No such host') { break }
            Start-Sleep -Milliseconds 700
        }
    }

    if ($null -eq $resp) {
        if ($lastErr -match '403|Forbidden|429|Too Many') { $st.status = 'Blocked' } else { $st.status = 'Failed' }
        $st.msg = $lastErr
        Write-Host (" {0}: {1}" -f $st.status, $lastErr) -ForegroundColor Red
        $FeedStatus.Add([pscustomobject]$st)
        continue
    }

    try {
        $xmlText = Get-ResponseText $resp
        $doc = New-Object System.Xml.XmlDocument
        $doc.XmlResolver = $null
        $doc.LoadXml($xmlText)
    } catch {
        $st.status = 'Failed'; $st.msg = 'Response is not a valid RSS/Atom feed'
        Write-Host ' Failed: not a valid RSS/Atom feed' -ForegroundColor Red
        $FeedStatus.Add([pscustomobject]$st)
        continue
    }

    $items = @()
    if ($doc.rss -and $doc.rss.channel) { $items = @($doc.rss.channel.item) }
    elseif ($doc.feed) { $items = @($doc.feed.entry) }
    elseif ($doc.RDF) { $items = @($doc.RDF.item) }
    $items = @($items | Where-Object { $null -ne $_ })
    $st.items = $items.Count

    if ($items.Count -eq 0) {
        $st.status = 'Empty'; $st.msg = 'Feed returned no items'
        Write-Host ' No items' -ForegroundColor DarkYellow
        $FeedStatus.Add([pscustomobject]$st)
        continue
    }

    $matched = 0; $dups = 0; $undated = 0; $inWindow = 0
    foreach ($it in $items) {
        $date = Get-ItemDate $it
        if (-not $date) { $undated++; continue }
        if ($date -lt $Cutoff) { continue }
        $inWindow++

        $title = ConvertTo-PlainText (Get-NodeText $it.title)
        if (-not $title) { $title = 'Untitled' }
        $bodyRaw = (Get-NodeText $it.description) + ' ' + (Get-NodeText $it.summary) + ' ' + (Get-NodeText $it.encoded) + ' ' + (Get-NodeText $it.content)
        $body = ConvertTo-PlainText $bodyRaw
        $catText = ConvertTo-PlainText (Get-NodeText $it.category)

        $tags = Get-ArticleTags -Title $title -Body ($body + ' ' + $catText) -Source $feed.Name
        if ($tags.Keywords.Count -eq 0 -and $tags.Categories.Count -eq 0) { continue }

        $link = Get-ItemLink -Item $it -FeedUrl $feed.Url
        if (-not $link) { continue }
        $key = Get-LinkKey $link
        if ($ExistingLinks.ContainsKey($key)) { $dups++; $DuplicatesSkipped++; continue }
        if ($SeenThisRun.ContainsKey($key)) { continue }
        $SeenThisRun[$key] = $true

        $summary = ConvertTo-PlainText (Get-NodeText $it.description)
        if (-not $summary) { $summary = ConvertTo-PlainText (Get-NodeText $it.summary) }
        if (-not $summary) { $summary = $body }

        $Results.Add([pscustomobject]@{
            Date       = $date
            Source     = $feed.Name
            Title      = $title
            Summary    = (Get-Snippet $summary)
            Link       = $link.Trim()
            Keywords   = $tags.Keywords
            Categories = $tags.Categories
            Mitre      = $tags.Mitre
            CVEs       = $tags.CVEs
            IsNew      = $TrackNewLinks
        })
        $matched++
        $NewLinksCount++
    }

    $st.inWindow = $inWindow
    $st.matched = $matched
    $notes = @()
    if ($dups -gt 0) { $notes += "$dups already known" }
    if ($undated -gt 0) { $notes += "$undated without a date skipped" }
    $st.msg = ($notes -join ', ')
    if ($matched -gt 0) {
        $line = " {0} new" -f $matched
        if ($notes.Count) { $line += ' (' + ($notes -join ', ') + ')' }
        Write-Host $line -ForegroundColor Green
    } elseif ($inWindow -eq 0) {
        Write-Host (" Nothing published in the last {0} day(s)" -f $Days) -ForegroundColor DarkGray
    } else {
        Write-Host ' No matches' -ForegroundColor DarkGray
    }
    $FeedStatus.Add([pscustomobject]$st)
}

# =====================================================================
#  MERGE WITH PREVIOUS REPORT
# =====================================================================
Write-Host ''
Write-Host '[*] Building report...' -ForegroundColor Cyan
$AllResults = New-Object System.Collections.Generic.List[object]
foreach ($r in $Results) { $AllResults.Add($r) }

if ($PreviousCsvPath) {
    foreach ($row in $PreviousData) {
        if (-not $row.Link) { continue }
        $key = Get-LinkKey $row.Link
        if ($SeenThisRun.ContainsKey($key)) { continue }
        $SeenThisRun[$key] = $true

        $d = ConvertFrom-CsvDate $row.Date
        if (-not $d) { $d = Get-Date '2000-01-01' }
        $src = [string]$row.Source
        if ($src -match '^https?://') {
            if ($FeedNameByUrl.ContainsKey($src)) { $src = $FeedNameByUrl[$src] } else { $src = ([System.Uri]$src).Host -replace '^www\.', '' }
        }
        $title = [string]$row.Title
        $kwText = [string]$row.Keywords
        $summary = ''
        if ($row.PSObject.Properties['Summary']) { $summary = [string]$row.Summary }
        $tags = Get-ArticleTags -Title $title -Body ($summary + ' ' + $kwText) -Source $src

        $mitreIds = @()
        if ($row.PSObject.Properties['MitreTechniques'] -and $row.MitreTechniques) {
            $mitreIds = @([regex]::Matches([string]$row.MitreTechniques, 'T\d{4}(?:\.\d{3})?') | ForEach-Object { $_.Value } | Select-Object -Unique)
        }
        if ($mitreIds.Count -eq 0) { $mitreIds = $tags.Mitre }
        $cats = $tags.Categories
        if ($row.PSObject.Properties['Categories'] -and $row.Categories) {
            $cats = @(([string]$row.Categories -split ';\s*') | ForEach-Object { $CategoryNameToId[$_.Trim()] } | Where-Object { $_ })
        }
        $cves = $tags.CVEs
        if ($row.PSObject.Properties['CVEs'] -and $row.CVEs) { $cves = @(([string]$row.CVEs -split '[;,]\s*') | Where-Object { $_ }) }
        $kws = @(($kwText -split ',\s*') | Where-Object { $_ })

        $AllResults.Add([pscustomobject]@{
            Date       = $d
            Source     = $src
            Title      = $title
            Summary    = $summary
            Link       = [string]$row.Link
            Keywords   = [string[]]$kws
            Categories = [string[]]$cats
            Mitre      = [string[]]$mitreIds
            CVEs       = [string[]]$cves
            IsNew      = $false
        })
    }
}

$Sorted = @($AllResults | Sort-Object -Property Date -Descending)

# =====================================================================
#  CSV
# =====================================================================
$Timestamp = Get-Date -Format 'yyyy-MM-dd_HH-mm'
$DesktopPath = [Environment]::GetFolderPath('Desktop')
if (-not $DesktopPath -or -not (Test-Path $DesktopPath)) { $DesktopPath = Join-Path $env:USERPROFILE 'Desktop' }
$CsvPath = Join-Path $DesktopPath "Soldier-X_Report_$Timestamp.csv"
$HtmlPath = Join-Path $DesktopPath "Soldier-X_Report_$Timestamp.html"
$catNameById = @{}
foreach ($c in $CategoryDefs) { $catNameById[$c.Id] = $c.Name }
$inv = [Globalization.CultureInfo]::InvariantCulture

$Sorted | ForEach-Object {
    $r = $_
    [pscustomobject][ordered]@{
        Date            = $r.Date.ToString('yyyy-MM-dd HH:mm', $inv)
        Source          = $r.Source
        Title           = $r.Title
        Categories      = (@($r.Categories | ForEach-Object { $catNameById[$_] }) -join '; ')
        Keywords        = ($r.Keywords -join ', ')
        MitreTechniques = (@($r.Mitre | ForEach-Object { if ($MitreMeta.ContainsKey($_)) { "$_ - $($MitreMeta[$_].n)" } else { $_ } }) -join '; ')
        CVEs            = ($r.CVEs -join '; ')
        Summary         = $r.Summary
        Link            = $r.Link
    }
} | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8

# =====================================================================
#  HTML DATA
# =====================================================================
$jsItems = New-Object System.Collections.Generic.List[object]
foreach ($r in $Sorted) {
    $jsItems.Add([pscustomobject][ordered]@{
        d   = $r.Date.ToString('yyyy-MM-dd HH:mm', $inv)
        ts  = ([DateTimeOffset]$r.Date).ToUnixTimeSeconds()
        src = [string]$r.Source
        t   = [string]$r.Title
        s   = [string]$r.Summary
        u   = [string]$r.Link
        k   = [string[]]@($r.Keywords)
        c   = [string[]]@($r.Categories)
        m   = [string[]]@($r.Mitre)
        cve = [string[]]@($r.CVEs)
        n   = [bool]$r.IsNew
    })
}

$SX = [ordered]@{
    generated = (Get-Date).ToString('yyyy-MM-dd HH:mm', $inv)
    days      = $Days
    vulnDays  = $VulnDays
    trackNew  = $TrackNewLinks
    cats      = @($CategoryDefs | ForEach-Object { [pscustomobject][ordered]@{ id = $_.Id; name = $_.Name; color = $_.Color } })
    tactics   = [string[]]$TacticOrder
    mitre     = $MitreMeta
    items     = $jsItems.ToArray()
    kev       = $KevRecent.ToArray()
    kevIds    = [string[]]@($KevMap.Keys)
    feeds     = $FeedStatus.ToArray()
}
$Json = ConvertTo-Json -InputObject $SX -Depth 6 -Compress
$Json = $Json.Replace('</', '<\/').Replace([string][char]0x2028, '\u2028').Replace([string][char]0x2029, '\u2029')

# =====================================================================
#  HTML TEMPLATE (single-quoted: nothing inside is expanded by PowerShell)
# =====================================================================
$Template = @'
<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Soldier-X | Threat Intelligence Report</title>
<link rel="icon" type="image/png" href="data:image/png;base64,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">
<script src="https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.1/chart.umd.min.js"></script>
<style>
:root{
  --bg:#f3f5f9;--panel:#ffffff;--panel2:#f7f9fc;--border:#e3e8f0;--txt:#172033;--muted:#5f6b82;
  --accent:#0087a3;--accent-soft:rgba(0,135,163,.10);--red:#d7193a;--orange:#d9711a;--mitre:#c05f00;--mitre-soft:rgba(230,126,34,.12);
  --chip:#eef2f8;--row-hover:#f5f8fc;--new:#e11d48;--shadow:0 1px 2px rgba(16,24,40,.05),0 6px 18px rgba(16,24,40,.06);
  --radius:14px;--logo:#0891b2;--mono:ui-monospace,SFMono-Regular,Consolas,"Cascadia Mono",monospace
}
[data-theme=dark]{
  --bg:#080d18;--panel:#0f1728;--panel2:#0c1322;--border:#1d2940;--txt:#e5ebf6;--muted:#8794ae;
  --accent:#22d3ee;--logo:#22d3ee;--accent-soft:rgba(34,211,238,.10);--red:#ff4d6a;--orange:#ff9f43;--mitre:#ffb057;--mitre-soft:rgba(255,159,67,.12);
  --chip:#16213a;--row-hover:#111c30;--new:#ff4d6a;--shadow:0 1px 2px rgba(0,0,0,.35),0 10px 28px rgba(0,0,0,.28)
}
*{box-sizing:border-box;margin:0;padding:0}
html{scroll-behavior:smooth}
body{font-family:"Segoe UI",system-ui,-apple-system,Roboto,Arial,sans-serif;background:var(--bg);color:var(--txt);line-height:1.5;font-size:14px;transition:background .25s,color .25s}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
button{font:inherit;color:inherit;cursor:pointer}
.muted{color:var(--muted)}
.small{font-size:12px}
.sx-bg{position:fixed;inset:0;display:flex;align-items:center;justify-content:center;pointer-events:none;z-index:0;opacity:.11;mix-blend-mode:screen}
.sx-bg img{width:min(82vw,980px);height:auto}
html:not([data-theme=dark]) .sx-bg{opacity:.06;filter:invert(1) hue-rotate(180deg);mix-blend-mode:multiply}

/* top bar */
.topbar{position:sticky;top:0;z-index:50;display:flex;align-items:center;justify-content:space-between;gap:16px;padding:12px 28px;background:color-mix(in srgb,var(--panel) 85%,transparent);backdrop-filter:blur(10px);border-bottom:1px solid var(--border)}
.brand{display:flex;align-items:center;gap:12px}
.brand-logo{width:56px;height:56px;border-radius:12px;object-fit:cover;border:1px solid rgba(34,211,238,.5);box-shadow:0 0 18px rgba(34,211,238,.35)}
.brand-name{font-size:22px;font-weight:800;letter-spacing:2.5px;line-height:1}
.brand-name span{color:var(--logo)}
.brand-sub{font-size:11px;letter-spacing:1.4px;text-transform:uppercase;color:var(--muted);margin-top:3px}
.meta{display:flex;align-items:center;gap:10px;flex-wrap:wrap;justify-content:flex-end}
.pill{display:inline-flex;align-items:center;gap:6px;padding:5px 11px;border-radius:999px;background:var(--chip);border:1px solid var(--border);font-size:12px;color:var(--muted);white-space:nowrap}
.pill b{color:var(--txt);font-weight:600}
.icon-btn{width:36px;height:36px;border-radius:10px;border:1px solid var(--border);background:var(--panel);display:inline-flex;align-items:center;justify-content:center;font-size:16px}
.icon-btn:hover{border-color:var(--accent)}

.wrap{position:relative;z-index:1;max-width:1480px;margin:0 auto;padding:22px 28px 40px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:var(--radius);box-shadow:var(--shadow)}
.card-title{font-weight:700;font-size:13px;letter-spacing:.4px;text-transform:uppercase;color:var(--muted)}

/* KPIs */
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(165px,1fr));gap:12px;margin-bottom:18px}
.kpi{padding:14px 16px;text-align:left;border:1px solid var(--border);background:var(--panel);border-radius:var(--radius);box-shadow:var(--shadow);position:relative;overflow:hidden;transition:transform .15s,border-color .15s}
.kpi::before{content:"";position:absolute;left:0;top:0;bottom:0;width:4px;background:var(--k,var(--accent))}
.kpi.click:hover{transform:translateY(-2px);border-color:var(--k,var(--accent))}
.kpi .lbl{font-size:11px;text-transform:uppercase;letter-spacing:.8px;color:var(--muted);font-weight:600}
.kpi .val{font-size:28px;font-weight:800;line-height:1.15;margin-top:4px;color:var(--k,var(--txt))}
.kpi .sub{font-size:12px;color:var(--muted)}

/* scope chips */
.scope{display:flex;align-items:flex-start;gap:12px;margin-bottom:14px}
.scope-label{font-size:11px;font-weight:700;letter-spacing:1px;text-transform:uppercase;color:var(--muted);padding-top:8px;min-width:46px}
.chips{display:flex;flex-wrap:wrap;gap:8px}
.chip{display:inline-flex;align-items:center;gap:7px;padding:6px 12px;border-radius:999px;border:1px solid var(--border);background:var(--panel);font-size:13px;font-weight:600;transition:all .15s}
.chip .dot{width:8px;height:8px;border-radius:50%;background:var(--c,var(--accent))}
.chip .cnt{font-size:11px;font-weight:700;padding:1px 7px;border-radius:999px;background:var(--chip);color:var(--muted)}
.chip:hover{border-color:var(--c,var(--accent))}
.chip.on{background:var(--c,var(--accent));border-color:var(--c,var(--accent));color:#fff}
.chip.on .dot{background:#fff}
.chip.on .cnt{background:rgba(255,255,255,.25);color:#fff}
.chip.zero{opacity:.45}

/* toolbar */
.toolbar{display:flex;flex-wrap:wrap;align-items:center;gap:10px;margin-bottom:12px}
.search{flex:1 1 240px;min-width:220px;position:relative}
.search input{width:100%;padding:10px 14px 10px 36px;border-radius:10px;border:1px solid var(--border);background:var(--panel);color:var(--txt);font-size:14px;outline:none}
.search input:focus,select:focus{border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-soft)}
.search::before{content:"";position:absolute;left:13px;top:50%;width:12px;height:12px;margin-top:-8px;border:2px solid var(--muted);border-radius:50%}
.search::after{content:"";position:absolute;left:24px;top:50%;width:6px;height:2px;margin-top:3px;background:var(--muted);transform:rotate(45deg)}
select{padding:9px 12px;border-radius:10px;border:1px solid var(--border);background:var(--panel);color:var(--txt);font-size:13px;outline:none}
.btn{display:inline-flex;align-items:center;gap:7px;padding:9px 12px;border-radius:10px;border:1px solid transparent;font-weight:600;font-size:13px;white-space:nowrap;transition:all .15s}
.btn:hover{transform:translateY(-1px)}
.btn-mitre{background:linear-gradient(135deg,#ff9f43,#e8590c);color:#fff}
.btn-vuln{background:linear-gradient(135deg,#ff4d6a,#c81e3f);color:#fff}
.btn-ghost{background:var(--panel);border-color:var(--border)}
.btn-ghost:hover{border-color:var(--accent);color:var(--accent)}
.active-filters{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:12px}
.af{display:inline-flex;align-items:center;gap:6px;padding:4px 6px 4px 11px;border-radius:999px;background:var(--accent-soft);color:var(--accent);font-size:12px;font-weight:600;border:1px solid transparent}
.af button{border:none;background:transparent;width:20px;height:20px;border-radius:50%;font-size:14px;line-height:1;color:inherit}
.af button:hover{background:rgba(127,127,127,.2)}

/* charts */
.charts{display:grid;grid-template-columns:1.6fr 1fr;gap:14px;margin-bottom:16px}
.chart-card{padding:14px 16px}
.chart-box{height:190px;margin-top:8px;position:relative}

/* list */
.list-card{overflow:hidden}
.list-head{display:flex;justify-content:space-between;align-items:center;padding:14px 18px;border-bottom:1px solid var(--border)}
.table-wrap{overflow-x:auto}
table.grid{width:100%;border-collapse:collapse;min-width:900px}
.grid th{position:sticky;top:0;text-align:left;font-size:11px;letter-spacing:.8px;text-transform:uppercase;color:var(--muted);background:var(--panel2);padding:10px 14px;border-bottom:1px solid var(--border);font-weight:700}
.grid td{padding:14px;border-bottom:1px solid var(--border);vertical-align:top}
.grid tbody tr{transition:background .12s}
.grid tbody tr:hover{background:var(--row-hover)}
.grid tr.is-new td:first-child{box-shadow:inset 3px 0 0 var(--new)}
.c-date{white-space:nowrap;font-family:var(--mono);font-size:12.5px}
.src{display:inline-block;font-size:12px;font-weight:600;padding:3px 9px;border-radius:7px;background:var(--chip);border:1px solid var(--border);white-space:nowrap;max-width:150px;overflow:hidden;text-overflow:ellipsis;vertical-align:top}
.ttl{font-weight:650;font-size:14.5px;color:var(--txt);line-height:1.35}
.ttl:visited{color:var(--muted)}
.ttl:hover{color:var(--accent)}
.new{display:inline-block;margin-left:8px;padding:1px 7px;border-radius:6px;background:var(--new);color:#fff;font-size:10px;font-weight:800;letter-spacing:.6px;vertical-align:2px}
.sum{color:var(--muted);font-size:13px;margin-top:5px;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden}
.tags{display:flex;flex-wrap:wrap;gap:6px;margin-top:8px}
.tag{display:inline-flex;align-items:center;gap:5px;padding:2px 9px;border-radius:999px;font-size:11px;font-weight:600;border:1px solid color-mix(in srgb,var(--c) 45%,transparent);color:var(--c);background:color-mix(in srgb,var(--c) 10%,transparent);cursor:pointer}
.tag:hover{background:color-mix(in srgb,var(--c) 22%,transparent)}
.cve{font-family:var(--mono);font-size:11px;font-weight:600;padding:2px 8px;border-radius:6px;background:var(--chip);border:1px solid var(--border);color:var(--txt)}
.cve.kev{border-color:var(--red);color:var(--red);background:color-mix(in srgb,var(--red) 10%,transparent)}
.kw{font-size:11.5px;color:var(--muted);margin-top:7px}
.mb{display:inline-block;margin:0 5px 5px 0;padding:3px 8px;border-radius:6px;border:1px solid color-mix(in srgb,var(--mitre) 40%,transparent);background:var(--mitre-soft);color:var(--mitre);font-family:var(--mono);font-size:11px;font-weight:700}
.mb:hover{background:var(--mitre);color:#fff}
.ai{display:flex;flex-direction:column;gap:5px}
.ai-b{border:none;border-radius:7px;padding:5px 9px;font-size:11px;font-weight:700;color:#fff;text-align:left}
.ai-b:hover{filter:brightness(1.12)}
.gpt{background:#10a37f}.cl{background:#c96442}.gem{background:#3b7bf2}
.more{text-align:center;padding:14px}
.empty{padding:50px;text-align:center;color:var(--muted)}
.foot{text-align:center;color:var(--muted);font-size:12px;margin-top:22px}

/* modals */
.modal{position:fixed;inset:0;z-index:200;background:rgba(3,7,15,.66);backdrop-filter:blur(3px);display:none;align-items:flex-start;justify-content:center;padding:4vh 16px;overflow-y:auto}
.modal.open{display:flex}
.mbox{width:100%;max-width:1200px;background:var(--panel);border:1px solid var(--border);border-radius:16px;box-shadow:0 30px 80px rgba(0,0,0,.45);overflow:hidden;animation:pop .18s ease-out}
@keyframes pop{from{transform:translateY(14px);opacity:0}to{transform:none;opacity:1}}
.mhead{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:16px 22px;color:#fff}
.mhead h2{font-size:18px;font-weight:700}
.mhead .x{width:34px;height:34px;border-radius:50%;border:none;background:rgba(255,255,255,.15);color:#fff;font-size:20px}
.mhead .x:hover{background:rgba(255,255,255,.3)}
.h-mitre{background:linear-gradient(135deg,#ff9f43,#d9480f)}
.h-vuln{background:linear-gradient(135deg,#ff4d6a,#a3122f)}
.h-feeds{background:linear-gradient(135deg,#0ea5c6,#1d4ed8)}
.mbody{padding:20px 22px}
.msearch{width:100%;padding:10px 14px;border-radius:10px;border:1px solid var(--border);background:var(--panel2);color:var(--txt);margin-bottom:14px;outline:none}
.msearch:focus{border-color:var(--accent)}
.tactics{display:grid;grid-template-columns:repeat(7,1fr);gap:8px;margin-bottom:16px}
.tac{padding:10px;border-radius:10px;border:1px solid var(--border);background:color-mix(in srgb,#ff9f43 calc(var(--h)*60%),var(--panel2));text-align:left}
.tac .tn{font-size:11px;font-weight:700;line-height:1.2;min-height:27px}
.tac .tc{font-size:20px;font-weight:800}
.tac.on{outline:2px solid var(--mitre)}
.tac.zero{opacity:.5}
.tgroup{margin-top:18px}
.tgroup h3{font-size:13px;text-transform:uppercase;letter-spacing:1px;color:var(--mitre);margin-bottom:8px}
.tech{border:1px solid var(--border);border-left:4px solid var(--mitre);border-radius:10px;padding:12px 14px;margin-bottom:10px;background:var(--panel2)}
.tech-h{display:flex;justify-content:space-between;gap:12px;align-items:center;flex-wrap:wrap}
.tech-id{font-family:var(--mono);font-weight:800;color:var(--mitre)}
.tech-n{font-weight:650}
.tech-c{background:var(--mitre);color:#fff;border-radius:999px;padding:2px 10px;font-size:12px;font-weight:700}
.tech ul{margin:8px 0 0 18px;font-size:13px}
.tech li{margin:3px 0}
.link-btn{border:none;background:none;color:var(--accent);font-weight:600;font-size:12px;padding:0}
.tabs{display:flex;gap:6px;border-bottom:1px solid var(--border);margin-bottom:16px}
.tab{border:none;background:none;padding:9px 14px;font-weight:600;color:var(--muted);border-bottom:2px solid transparent;margin-bottom:-1px}
.tab.on{color:var(--red);border-bottom-color:var(--red)}
.sev{display:grid;grid-template-columns:repeat(5,1fr);gap:10px;margin-bottom:14px}
.sev button{padding:12px;border-radius:10px;border:1px solid var(--border);background:var(--panel2);text-align:left;border-left:4px solid var(--sc)}
.sev button.on{background:color-mix(in srgb,var(--sc) 14%,var(--panel2))}
.sev .l{font-size:11px;text-transform:uppercase;letter-spacing:.8px;color:var(--muted);font-weight:700}
.sev .v{font-size:24px;font-weight:800;color:var(--sc)}
.vt{width:100%;border-collapse:collapse;font-size:13px}
.vt th{text-align:left;font-size:11px;text-transform:uppercase;letter-spacing:.7px;color:var(--muted);padding:8px 10px;border-bottom:1px solid var(--border);background:var(--panel2)}
.vt td{padding:9px 10px;border-bottom:1px solid var(--border);vertical-align:top}
.vt td.desc{color:var(--muted);max-width:560px}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:10.5px;font-weight:800;letter-spacing:.4px;color:#fff;text-transform:uppercase;white-space:nowrap}
.b-CRITICAL{background:#b91c1c}.b-HIGH{background:#ea580c}.b-MEDIUM{background:#ca8a04}.b-LOW{background:#15803d}.b-NONE,.b-UNKNOWN{background:#64748b}
.b-ok{background:#15803d}.b-bad{background:#b91c1c}.b-warn{background:#b45309}.b-kev{background:var(--red)}
.loading{padding:40px;text-align:center;color:var(--muted)}
.spinner{width:34px;height:34px;border:4px solid var(--border);border-left-color:var(--red);border-radius:50%;margin:0 auto 14px;animation:spin 1s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
.note{font-size:12px;color:var(--muted);margin:8px 0 14px}
.toast{position:fixed;left:50%;bottom:26px;transform:translateX(-50%) translateY(30px);opacity:0;background:#111827;color:#fff;padding:10px 18px;border-radius:10px;font-size:13px;z-index:300;transition:all .25s;pointer-events:none}
.toast.show{opacity:1;transform:translateX(-50%)}

@media (max-width:1000px){.charts{grid-template-columns:1fr}.tactics{grid-template-columns:repeat(4,1fr)}.sev{grid-template-columns:repeat(3,1fr)}}
@media (max-width:640px){.topbar{padding:10px 14px}.wrap{padding:16px 12px}.brand-sub{display:none}.meta .pill{display:none}.scope{flex-direction:column;gap:6px}.tactics{grid-template-columns:repeat(2,1fr)}}
</style>
</head>
<body>

<div class="sx-bg" aria-hidden="true"><img src="data:image/jpeg;base64,/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAoHBwgHBgoICAgLCgoLDhgQDg0NDh0VFhEYIx8lJCIfIiEmKzcvJik0KSEiMEExNDk7Pj4+JS5ESUM8SDc9Pjv/2wBDAQoLCw4NDhwQEBw7KCIoOzs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozs7Ozv/wAARCAIkA4QDASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEAAwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdhcRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwDxyiiirJCiiimAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFAgooooAKKKKACiiigApaSloAKKKKACiiigAooooAKKKKACiiloASiiigAoopaAEpaKKACkpaMUwEpaMUuKBCUUuKSgApKWikAlFLRQMKKKKACkpaSgAoopaAEopaSgAooooAKKKKACiiigAooooAKKKKACiiigApKWigBKKKKACiiigAooooAKKKKBhRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRSAKKKKACiiigAooopgFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQIKKKKACiiigAooooAKWiigBKWiigBKKWigAooooAKKWkoAWiiigApKWigAooooEFFLijFMBKXFLinBaLCuMxS7akCZq3Y6Ze6nci2sLSa6mP8EKFj+nT8adhXKO2nbOK9M0L4MatdhZdZuotOjPPlJiWX9PlH5mvRtC+H/hvw8yPa6etxcKR/pF1+8fPt2H4Ck2kNJs+bTGRnI6dabtr23V/7G1+6ni17SI5XWV1W7tf3U6gMQOejdO9cpqHwuacNL4b1SLUR1+yz4hnHsM8N+lFwseeYpMVe1DTL3S7k21/aTWsw/gmQqfwz1/CqhWmK5HRTiKTFIq4lFLSUAFFFFABRRRSAKKKKYBRRRQMSilopAJRRS0AJRRRQAUUUUAFJS0lABRRRQAtJRRQAUUUUAFFFLQAlFFFABRRRQMKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKBBRRRQAUUtFACUUtFACUtFFABRRRigAooooAKKWigAooopiCilooASilxS4oAbS4pwFKFosK43FKBTwlOCU7E8xGFpwStTSPD2r67L5el6fPdnoWjX5V+rHgfnXoWh/Ba6lKya7qEdsveC1+d/oWPA/WnotxavY8rEf69K6rQfhx4k13bJFYG1t2/5b3f7tceoB5P4CvbdE8F+HfD2G0/TYvOH/Leb95J+Z6fhitxstyTn61Dn2LUO555ofwc0Sx2yatcy6lKOTGv7qL9OT+dd5ZWNlptsLbT7SG0hH8EKBR+nWpu+BzXNa78QfDXh0sl3qKTXC/8ALvbfvX/HHA/E1DbZoopHSEYqK4v7TT4PtN9cw20K8mSZwi/ma8a17426pdhotEs49Pj7TS4ll/AfdH6153qWq6hq9wbjUb2e7lP8UzlsfT0/CiwXPWpXju2mvbOSO5tnldhNCwdeWJ5x0/HFRL82DnpyK8mtL+70+cXFncy28o6PE5U/mK6nT/iBOCF1azjuh3mhxDL9TgbW/ED61dyLHoX9ryzWn2LUoYNTtf8AnjeJvx9G6isO/wDAfhjVsyaZey6LO3SC5/ewE+gfqPxosNa0nVgBZX8fmn/lhcYik/DJ2t+B/CrUgeOQxyI0bjqrAg/kaAOG13wJ4g0BTLdWDTWva6tj5sRHrkcj8QK53aD0r2Sx1G805t1ncvDnqqn5T9R0NNvbHw9r5J1jRkinbreaefJk+pX7rUxWR45tpu2vQr74W3Eu5/Dupwamo5+zy/uZx+B4P4EVxeo6XfaVcm21GzmtJh/BMhUn6Z6/hT0FqihijFSFaQrRYLjKMU7FGKQ7jaKXFFADaKWigYlFFFABRRRQMSilpKQBRRRQAUUUUAFFFFABRRSUALSUtFACUtJS0AJRRRQAUUUUDCiiigAooooAKKKKBBRRRQMKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigQUUUtACUtFFABRRRQAUUUUAFFFFAC0UlLQAUUUUCCiloxTAKKXFKFoFcQCl208JTwlOxLkRbacEqdIWZgqqSzdABkn8K6vRvhn4n1ja4sfsUDf8tbw+WMey/eP5VVrE819jjwlT21nPdzrBbQSTyt0jiQsx/AV7To3wb0azCyatdzahIOsafuo/0+Y/nXc6dpmn6RAINNsoLOP0hQLn6nqfxqHNLYpQk9zxTRPhF4h1LbJfCLS4Dzmc7pMeyD+pFeg6L8KvDGlbZLmCTU5x/FdH5M+yDj8812fFMmlit4WmnlSKJOWeRgqj6k8VDm2aKCQ6OKOCFYYY0iiUYWONQqgewFHSuI1v4t+GdJ3R2sz6pOONtqPkz7uePyzXnWufGDxJqm6OxaPS4T2txmTHu5/oBSs2Voj3DVNa0zRIPO1S/gs07ec4BP0HU/gK8+1z43aZbbotEsJb1+00/wC6j/L7x/SvGLi5nu52nuZpJpW+9JI5Zj+JqKnyiudJr3xA8SeItyXmoPHbt/y72/7uP8QOT+JNc3RRiqsISjrS0UCEopaSgYVtaX4t1jS41hS4FxbL0t7keYg+meV/4CRWLiigD0XTvG2jXmFvY5dNlP8AEMzQn/2df/Hq6GMLNb/aLaSO5g/57W7iRR9SOn44rxmp7S8urGcXFpcS28o6PE5U/mKAsj1vzCcEHp0Iq6NZuZbf7JfpDqVqesF5GJB+BPIrz+w+IF2mF1Wzhvl7yp+5l/MDafxX8a6iw17QtUCi11FYZj/ywvQIWz6BvuH8x9Kd+4rMW98F+FdXy9pJcaFcH+Fv39vn/wBCWuc1b4a+ItNiNxDbpqVqOk9i/mjHuv3h+VdnLFLbOFmjaMnkbhjP0Pf8KdBdXFrJ5ltM8L/3o2Kk/wCNNEM8faMqxVgQy8EEYIppWvarufT9bG3X9Itr84x9oUeVMP8AgS9awL/4a6VegvoOteTIelrqI2k+wkHH6UybnmW2k210Os+ENc0Ek6jps0cfaZRvjP8AwIcfnWKYsjI5FOwc5XxSYqcx47UwpSsUpEWKMU8rSYpWKuNpKdikxSGJRS0UAJSUtFACUUtJQMKKKKQBRRRQAUUUUAFFFFACUUtFACUUtJQAUUUUAFFFFAwooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigQUUUtACUUtFABSUUUALRRRQAUUUUAFFFLQAlLilxS4piuJS4pwWnhKdiXIjC08IalWP1rf0fwV4h1zabDS52jP/LaQeXH/AN9Nj9KqxDkc6EqRYvXvXrOj/BUArJreqgesNmuf/H2/wrutI8IeHtBw2n6XCJR/y2lHmSfmen4VPNFD5ZM8P0XwD4j1za1ppkiQn/ltcfuk/M8n8Aa73RvgtaRbZNa1N527w2g2r+Lnk/gBXpuWY5Yk/WjPbv6VDm3sWqaW5m6T4d0XQVC6XpsFu3eULukP1Y81pjk5JyfesbWPFmg6AD/aeqQQOP8AlkG3yH/gC5NcDrXxwgiDR6FpbSnoJ7w7R+CLz+ZqdWaaI9XJ/Sub1v4geGNA3Jdamks6/wDLC2/ev+OOB+JrwnW/HPiTxDuS/wBUl8kn/UQ/u4/++V6/jmsD6U1EVz1HXPjbfz7otD0+OzTtNcHzJP8Avn7o/WvPdW17Vtdm83VNRuLts5AlclV+i9B+AqhRg07IVxM0U4Lml2H0qrCuMxS4p231IpMAd/0osK4lFLVqx0y+1SbyLC0nu5P7kMZc/p0oAqUYPpXbWfwj8XXUXmy2cNmm0tm5mAIH+6uTW14N8PeGH8BLrms6Q99M160GVmZOOMcZApXKseXUV65JZ+AVG7/hEpMf9fjf41z3iq38IvoE8ujaNNp93DJGQ7zlwykkEYz9KVw0OEoxXXf8Kx8Uy6VbalaWcd3BcwrMghlG/awz904OfpmubvtOvtMnMF/aT2so/gmjKH9etO4WKuKMUuPWjFMVxtFOxRilYLmppXibWNHXy7O9cQd4JMSRH/gDZH5V1Fh8QLGbCanp72zf89rM7l/GNjkfg34VwXNFGw9z2TT7m01Zd2l3cN7xkpEcSD6xnDfkDUrZyUIII6gjkfhXi6syMGVirDkEHBFdJp/j3XLNVjuJk1GJeAl4u9gPZ+GH51SlbczlC+x6fZahe2Q229y6IesZ+ZD9VPFQX+keHdZy1/pKW87dbixPlk+5Xoa57T/Hmh3mFu1n02U/3x50X/fQG4fiDXR27JeQ+dZzRXUX/PS3cSAfXHI/ECtotM46qlFanM33wyuJMvomow36/wDPGX91KPz4P6Vyeo6Jf6VL5eoWc1s3bzEwD9D0NerIehq4LyVofJmKzxHrHModT+da+zuczryh5nh5gNRNER2r1+88JeHdRBItpNPlP8Vs2Uz/ALp/pXL6l8PdTgy9jLDfx+iHY/8A3yf8al0mXHGw+07HClKYVrUutPntZTFcwSQSD+GRSp/WqzW7DtWTgztjVTV0U8UmKnaIjtTChFQ0aqSIqSpCtNIqbFXG0lOpKBiUUtJSGFFFFABRRRQAUUUUAFFFFABRRRQAlFLRQAlFFFABRRRQAUUUUDCiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKBBS0lFAC0UlFAC0UUUAFFFFABRRRQAUtJS0AGKcBSqua6TRfAfiTXAr2ekz+U3SaUeWmPq2M/hmmiGznVSpBH68V6zpPwTAAfWtWC+sNmuT/wB9N/hXbaR4L8N6EQ1lpMTSj/lvcfvX/M8D8KfMkLlkzw3R/BfiHXCGsNKnkjP/AC1ddif99NgflXeaP8Fidr63qqp6w2a7j/32ePyFeql2cYY/hTelS5voUqa6mNpHgzw5oW1rHSomlX/ltP8AvX+uT0/Ctwsz/eOao6jrOmaPD5uqX9vZp285wpP0HU/gK4bWfjPoloGTSbS41CQdHf8Acx/r8x/IVGrLSSPR+lZ2ra/pOhx79U1G3tB2WR/mP0Ucn8q8L1r4qeKtX3JHeLp8B48uzXYce7nLfrXIPJJLK0sjs8jHLOxyT9SaaiHMe0618a9LtQ0ejWE18/aWf91H+X3j+lee638SvFOubkl1JrWBv+WNoPKXHuR8x/E1yxNAGarlRPMxSSSSTknqT1NNp5QjqcVatNMurxd8FtJIm4IXC/KCTgAn6mrUW9ERKcYq8mUwCegpdvqa220JYCyXN/AJBIsaxwZlLE4z09AaYbbT4trLDLNiZlDTyLGrBQcgr1HNaewktzD61B/Dr/XmY4AFOyQOAPyrWiuDB89qlumIWJMcJfGTnBJ79vbFUrnZA6KobzAo3iRVxnHbHWh0+VXuVGq5O1ipk9zR0/Ghjkk8U08VkbIdVzS9Hvtb1GHT9Ogae5mOFQHH1JJ6AdzV3wp4V1Pxbqf2PT48ImDNO4OyJfU+p9B1NdnCnhjwv488O2OiXct1c2935d/dlvkcvhdoxxxk9OPcmpbKSN/w38GNN0+JLvxJcfbJev2eNisKn0J6t+grvbVrPS7YWul2UNtCvRY0CL+Q/rU19j7SVPYDFVGFZmg+4upJYJAznGxuBwOhrzHw66p8GIyTydUOPfmu61jU4NJ0u4u7hsIiEADqzEHAHvXmWk3RT4WadBkBZNTmJ98KP8apCZWmmMhIPA9KxPEQIsowpIDScgHrxWox54BIrI8Qyf6Ggx0k/oaoz6m9oesalpdlbfY9QuIAIl+VZCV6f3TkfpXUxfEJru3+yeItKtdVtjwcoA31wfl/LFcFp0vmafAR02AflxVkninZDu0dDfeA/DHipXl8IagLK9xuOn3JIB+meR+G4fSvNtU0q/0TUZdP1G2e3uYsbkb36EHoQfWukYPkNGzK68oynBU9iCOhrTlufDuteKtUsPE0ksLytHDbakGyYWRAnzeoJGST+nWhR6kOpaSjb+v6Z5+OaXGDj+VbXinwtqHhTURa3ih4pBuguY+UmX1B9fUViZpjAgUm3PQ1IZAYPK8iPdu3eZzu+nXGKYAaATGlSO1JVoiEQJsaTzcneGA247Y700IjdSAafKJTK9S21zPaTCe2mkglXo8blWH4inSW7xn5lIzyOOtQkVLTRSaZ1mn/ABE1e3IW/SLUYx1Mo2yf99r/AFBrq9L8c6Bf4WWeTT5T/DcrlPwdf6gV5RRVxqSjsznqYanPpb0PfIwJYRPCyTQnpLEwdPzGRUic4P614RY6lfaZN51heTWsn96FyufrjrXW6Z8T9Ut9q6lawagg6uB5Uv8A30vB/EV0wxK+0jzq2XT+w7nps0MV1F5VzEk6H+GRQw/WsDUPA2lXeWtg9m5/55ncv/fJ/pTtM8eeGtSwrXj6fKf4LxML+DrkfniuljUSQieJllibkSRsHQ/iOK6YzpzPHqUMRh3ezXpt/keY6h4D1S1y0KJdp/0zOG/75P8AQ1zV1YyW8pjmieKQfwupU/ka906ioLnT7W+j8u6gjmT+66gj9aUqMXsXTzOtB+8rr7n/AJfkeDPAfSomiI7V67qHw/0ucFrRpLVj2U7l/I/41ympeBNVtsmFEukH/PM4b/vk/wCNc0qEkepSzWhJ2k7ev+e34nElaYRWldafNbSGOeF4XH8MilT+tUZE2mueUWj1oVFJXRFSUporM1EooooGFFFFABRRRQAUUUUAFFFFABRRSUALSUUUAFFFFABRRRQAUUUtACUUUUDCiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigQUUUUAFLRRQAUUUUAFFFFABRRS0AJThSUopiZIo+Vvoa+qImYWtsMkjyI+/+yK+Vx9xvoa+p4f8Aj1t/+uEf/oIqZDiTq2eBzmqOq67pOiRl9T1K2tP9mSQbj9FHJ/KuT+K99eaf4PEtjdTWzvdxo7QuVJUhsjI7cCvCWld2LuxZj1Zjkn8alK5Tdj2jVvjVpFoWTSrG4v3HR5P3Mf8AVj+QriNX+K3irVgyR3i6fEf4LNdh/wC+jlv1rjDzSCqSsS2STTS3EzTTyvLIxyXdizH8TTBTgpNOCCqsS2MxnpThGfpUsaFmVVUszHAAGST6YrrNP8KW9sI5dbdxJIN0dhCMyyfXHT/PNawpOexy18VToK8vu6s5qw0q71GXyrS3edu+0cD6noK3V8Lw2flR39y0lzNkJb2g3lcd2IGQM8cCtS51+ws7WSJMQJA2wWNsQCx68uO3Yke45rl59fv7iKaANHDDMwLRwoF4HRc9dvt3PJro5aVLfV/1/X6HBGpi8S7xXLH8fv8A8vvNqOC2nuENskFutscrFbxefIDkDc7DjJJwATgVauxLEAbmFYlF3sQ3M2QMZLbgnUk9Tn0FcnHqNzDZtaRTNHC7h2VOCSOnPWrWl3O9wnk2m6BZJvNnYgvx09/WtIVo3t/X9fcKphJr3m9F9/3+vr+ZZ85JTBEszFBNI+xflUYGFwF+f8/eqkcUhit3VHDMJHLhArEf7zdRzU0c+z7LsvncQ2bODawcoT1Df1NQSmJIFEsEibYRhZpc5JPJUenXik2nq/629TeKa0X9b+g102yTrM0WUgH+tm3EE5PGOprOZw5yFC57DoKsS3oTz1gghSOZQv3OQPb0psOnXkskca20m6UFk3LjIHU81yzfM7ROuHuK8tP+GK5NX9D0W88QatBplhHvnnbAz0Ud2PsBzVKWJopWjkG1kOGHoa9S8KpH4C+G934tlRRqWpDybHd1VT90/jgsfZRWMtNDojZ6kGrahcWYX4d+BoJCysUvbpOJLmTHz8/wqOhPtjp15XX9Gg8H6laWX2kT6lblZrqRD8kTZBVFHcgDJJ9RxXb6C8/gHwybqS2Nz4m8QEfY4MbnCnoW9OTkjucDscdLoPgWy0bTJpNW232t6ijC5uZRv2FwQwXP1PPUn2rM0Oqvp0kaKdPuyxhh9D/+usvVNXttIsnuronaOFUfeduyiiBZP+Ef0kO2XS2WJj6suFP8q838VarJqutyqWIgt2MUSdhg4J+pI/lQlcG7FDxR4guNSEl1dyADBWGFT8qZHQep9TXLoPEkui2tnBaXpsoXeaIx274JfGTuA5+6Kh1jUBczrHF/q4SRu/vH1/StbxTrtvfwaHBaXDOtlpUMMm0nAfGWH1HSqJMbytXU/NFeg/7r1FcLfCIieOfYDuPmK2AfqahaVichm/76NLHO4WRXdsMpAySaoRr6PeKbQQk4Ksa1OtcnBMsXB7960hfSGPaG4xj6imJmzbyoZo3zlQ4J+gPP8q5ie6FzdyzyknzZGc+vJz/WtJJ2Swnf+6rY/EY/rVC1Eb2/2eYfIWyGHVT6j/CqWuiM2knzM6HTtX1LUdJi8JzmO7srqVVtJpVLNbN/snqPp257Vz2paZdaPqU9hepsngbawHQ+hHqCORVnS5JtN1SJBIVO9WR17N/Cw/H/AArsfF0UPirwnbeKbaMLdWn7i9Qdhn+hPHs3tVcicb9TmdaUKyT+F/n/AME4VbOYweesZaMDJYcgfWp7qSFrS1jW08iaNSHfGBKOzfXrVe2ZgxQuyqwOQDj6/pVkXUhii3SM7W5/dpJGGUe3/wBarilY0nzcy8iP7DK+nm9jDOqyeWwVSdvGQTUENvNclFgjMrPnATk8dauo7S3DGFY/MnTcnkyGPynXvg8Z9ql8zzQxT90Jv3iO0OWEq9VVl9afs0yPaSX9f15/cUoJLq2HMRaJl3bJE3IR0z/9cYq4NOg1CPzLdXtZD0WXJjc+iueh9m/OpVkfczQyRvwZuG52sMSIc8nP/wBep45jC43SGMkDDS5GY2HysxX5Wx0II6VoqatZ7GM6st46P+uhgSwyQSNHKhVlOGBGCD6Goitb17bT3cyzht0kmRscBT8uBgH7rfz9qrRaTLdTi3RDFcP9yKT5Q59AT0Pp2NYyotOyOiGIjy3k/Uydpo6VNLG8MrRSoyOhwysMFT6EUwjNYtHSpXGZq3p+q6hpU3m6fez2r+sMhXP1HQ/jVYrSYpD0Z3OmfFTVYMJqlrb6gndwPKk/NeD+Irr9N+IfhrUAFe5k0+U/w3afL/32uR+eK8XozWsa047M4quAw9XVxs/I+i4nS5iE1u6TxHpJEwdfzFLsyM44r58sL+702cTWN3Nayj+OGQof0r1Lwb4k1TXdFvf7SuRO0E8aI5RVYgqxOSAM9BXXSruclFo8LG5UqNOVSMrpHR3EdteSLbyQxzoxwRIoYfrXhVwPnbjHJ/nXuNmCbyPP96vErkfM31P8zTxa2KyL7fyKRFNp5ptecz6hDaKWkpFBRRRTAKKKKQBRRRQAUUUUAJRS0UAJRRRQAUUUtACUtJRQAtFJRQAUUUUDCiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKBC0lFFABRS0UAFFFFABRRRQAUUUUAFFFLQAU4U2nCmJkn8DfQ19SRcWtv/wBcI/8A0EV8tj7jfQ19Rp/qIP8ArjH/AOgipkEDiPjDj/hCU/6/Yv5NXhte4fGD/kS0/wCv6L/0F68QpRKYqipAtNQcVbhQEYKjnvWsVcxnKxCqGr2m6Tc6rdLbWke9yMkngKPUnsK19K8K32qW5nhREiBwHlbaD9PWuibSZ9LhitNOeOJFYSTSyAs1wemGQfwc9CRXZTw7er2PHxOZQg3CDXN+Xr/kZunW9pot5Fawoq3EyMf7SucBQAOTGp7Z7nrWTY6pcfbLmA6h+6Zmaa/w294x2BwSuf61q39vZ6hKbm7mkncsiG4kkCRp1OM/dA4xhd3HuazNYvZbizu5rCOCLT5JkgLx4Vn2rnG3+6ev5VpL3Vp0OeilUfvK7drt979L/gtFpsLDeaDc3EFr/ZyQxugR55GJ8s8kkDuewJ6ccVFdaCtxbwTabBMHm3uRJ8kQQf3Sx3ZHvVDTb22sYLl5IHkuyALeRTjyjzls9jTtXvbS6aEWbXRWKMqXnkJJyc4x2/rWLnGUbyt+R3KlUhVtTbt56rb1819xllq09Ft2uI71Y7YTy+QcbxlFXuc9m44NZZOOlSQXLwMSBuVhhkLEBvTOOuOtc8JKMrs76sHKDUdzavZ5UjlluL7Ek9mqxLFGMOp52n0x+FYUkkszh5pGkYDALHPFWtRvILtohb2i26RptwMZb64qnmrrT5pabEYenyxu1r8v0FBq1c6heXUiyy3Ds6DCkHGPyqpXafDWz01r7U9X1i0S6s9JsmnMbruBfIxweCcA4B9ax5mkb8ik7tHIC2kKRzyxypbO+zzghIPqAehIHOK9k1uCw8VeLPD+j286/wBhaXZC9lkHCFABt/RQPbJrotftNK8b+D0ggaIWs6CWzmjGBE46HHbHKsPrXknhNri08Rt4V1aZbG3up1hu94+YhTnyg3ZXOB6His73NrWPVvC1mmp6rd+OdRQ5uSY9Njcf6q3HCsB2LdfoT61rXMpkcyE8mnXU25hCi7I4htVQMAY9v0qncSJBC80rbUQZJqRlPWdW/s3wq8ycSxXMkUfHdjuB/WvHppbrVb0aXpcMtxeTttHl8knv/wDXPQV13jrV/N8I3O0vEz30ZRV5wPLYHJ7cL271zusXX/CI2TeH9H+S4nhQ6hfdJJd6hvKQ/wAKAEZxyapaEvUr+GILG00DXL65022vriJ4LeIXA3LFvLhmAHf5RiqEurWH3f7L0/I4JWBv8an0Fm/4RHW/T7TZ/wDoT1zbE72z6mmrCNT+0rHP/IPtP+/bf40f2lYtgfYLT/v23+NZVS2q5vIB6yL/ADFMC3qDRTW0JW0ggdZGUtECAy4BGR7c81Aga2fZKCAeR/jUl+xDsvYTPUMU27bDIN8ZOMd1z3HpVaGeqRbnmUaayg/fcD+v9KqRt8oxSOdkZgJzskPP6VGG20X1Ha6L3zTQjaf3kZyh/pXW+AtVhk1S/wBJnI+yanAWZT0DAfN+hP5VxUUhWQc8HrQ++O7b7O5DHK5U46jBH0rVTtZnJWoe1hKF7X2fb+mPmieGWRon3xxSFBMo+VvTn3HNOgmy6iYNjdklDgmu20TxHpnhfw61kLZL0zvuuFmXCSE8dweAPbNZfxC0yx03XIZtLijjsr60juIhHnbzkHGegyM496HFw6hTre1bjytefcxVk+zwAs/zwS5SGSPK4PXJqXc8QmMGHFtIJRPbylQgPXaDVWOS7W3L/M0VyNjMV3Z7ce9LEYN5W8tnURw7MRrtO7sWrVSBx3e/9fLz+/UvSTpG26UlI0lWa2ju4fmmVj82WHbvSoPLEhXzPKSbyriaBxLF5b/dUKeTz/nNVI5IvJicai6TLGyMsqFlA9FPNXLaAXbWxNnBM91CYIkgl2Msi9GYev8AOrUm/wCv68jCSUFr/X32Xd3111JrVWR2Uhm8thE7Rk7t+cITG/XIwCP61aS5YKbfZ86KTJCBkxnd8ybDyMdflPTtWeSkksS300scsqtHNPeRnCMvTaw5J4xVmLzpoUustJA3+kNvJmyw+RtzLhk4x/Otoy6I56kU9X/X+fUtXlnHrCGSd8ui7UnT5ueAAT1K+zYYe9YOpaXPpdx5FwqnIyrocq49Qf8AJFb8UrrGrMXGS0e8vuXaTwBKvPthwRWlHDbXqNaXcIdHG/b91gT0Zcd8dxkEdcUTpRqLTcxhiZ4d66x7f5HAFaYRW5q2hT6W65/eQyf6uUDhvY+h9vyrJeMr1rhlTcXZns0q0KkVKLuiCkNPK0wismbpiCvSPhmP+JLqn/X1D/6A1ebivSPhn/yBtU/6+Yf/AEBq2w/8WJwZp/udT0O1s/8Aj7i/3q8RufvN/vH+Zr2+yH+lxf71eIXI+Zvqf5muzF7o8XIvhn6opNTae3WmV5rPqkJRRRSGJRS0UhiUUUUAFFFFABRRRQAUlLSUAFFLSUAFLSUtABSUUUAFFFFAwooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKBBRRRQAUUUUAFFFLQAUUUUAFFFFABRRRQAUUUUALRSUtMApwptOFAiQfcb6GvqJD+4g/64R/8AoIr5cH3G+hr6iXiCD/rhH/6CKmQ4HD/F7nwWn/X7F/6C9eI4r234un/ii0/6/ov/AEF68ToiEiaJcgV1Hhbw8dYn3y5S1iP7xx/Ef7o9/wCVYmi6e+p3aW6OI1ALyyt0iQdWNegeH9btbiWbT7GAR6faRqI2wTJISeWPYA8nmu/DwTacjws0xNSFNxpb9X2X+fb7zau5o7O1EcPlwxRLtXcdqp6CsLUbzfHNIY98ccTys1whWPaRhdqZ+Y5GMt61avp5TICpigLghHf94+SM4Veg4zyAc461z2tWa3kTq088UrbWja6n2hizfKrL1GFBI4Fd85WWh89g6EeZOT3/AK/rX1Rzmr6tdavOZJ22JkFYVJ2IcAcD8KoRI8kyRIrMzsFAUZJz6D1q02mX6273LWsn2dF3mU8KVzjIz1Gas+HktZdUElxqAsRboZlkwMkr0AzxmvKtKc/e6n16lTpUn7PaPbX8jd1Sz/tNfs9rp21/NS0t5pisJj2KWcFB/OsVdPtrO1uxd3FpJMbbdGqMXKNuIxx0PH5VrGPTpwbltPvtUZLV5rkyZjVJG53BTgY4PT07064h1KzsLiIx6dpqNbW8MqhsswLH5h0565z6V0yjf3rf1/XmeXTqyglTTtqvJ7rzb7dF+JxrrtOCCD7im10utjTrq71Ge81YTXkSosAgiwkmB06np0PNc0cdq46kOV2PZoVvawva339r9UhM0UtGRUHQFdpo8o0/4TeILrgPf3sNmpzyQBuI/LNcV1rshv1P4W21hp8bXEthqElzewoPnVCMK+OpXqCR071MhxKmjeNNU8NaSLayaNlmmM7JMu5fu7cD0yeePQV2XxD0CHUvDQ8QgiO+tEiaQoMb42wMH/dJ4Ppx6V5Y48+6jiiB2ZCKCOeT/wDXr3XV7U3Wh6hYdpbWSNfqF4/VRUspFzw/rC6z4esNRZg0k0C+aR/z0Hyt+oz+NZPiPUTLcLZxn5Ivmf3Y9PyH865z4ba9bR6DLYXF3DHLDOzRRu4DMrLngHryD+dWZA4+d9xJ7mhIbOf8Zuw0HyyfvToceuA3+NZ/jdA3iJppG2hre3dD2YeSnT8q0dYEeoxPA5wM/I390joawLa5SaH+x9X+VIiRBMesJ9M/3T+n0qrE3L2gBf8AhD9bP/T1Z/zeuXk++31Ndbo1o0XgTW7jcCh1C2iXnkld5/kRXMLYXknzLbSlScg7etICtU9n/wAfsH/XVf5ipDpl6P8Al1k/75p1tZ3Ud3CzW8ihZFJJHTkUAO1Jf3jn/ps9VYB++j/31/nVzUDnc3YzNg1TLhAAh5/vf4VZG6sJMczSH/aP86ZSUoqSkrIepwKtWziCNptgZ+Que1U84qynMYX2q4vUzmtB0UxvLuNJgCrZUAcAEjj9cV0PiOYX3gjwxc4XfAk1q5HXCkYB/WuVjbYwPdTn8RXS6m/keDrKwux5d59qedIccrGw6sO2SeBVR95O5zVm4VKfL3/Cz/4Biwov2Qt9pZWU5EfY4/rWjC16dRzDfRO88R3SHGCvdSKzrc2vkMszOr5OCq5+lG21d4R57IG/1hK52cfrWsZWS/zHOPM3fz6XNC2nuorqzie1tpjbM0SowALg8YY+noabHAyxXNqNNlN3bS+bJNCc+WgPIPoPeohbqbS7WG5gPkOGG44eRcfw/wCFXbGDVtMubK6gEjDUV2oI5QTL6qew9ea0V/618jnm0k2mr/NX6/qxkd5Esk9xZ6i8UdpMJrO1uBv354Y85HerptJYdRks5LNbnyA88s+nNtZ1cZH1APas0yT2lre6ZcosR3BtkkfzqwPIB7cVb+zRBNMujY/u7lGQpYTkPIw45B+63qOhqo/1/WvkZVFb57fdffTz76u5LaymbypvtqpIIyZJJ1MZEgHyhXHDYIBGenOa1rNJPKQxwh0dZDttzvVWBGQU7EHPKHOOazIJHEEulrqQit0j894ruIACZTnywT64GcdalVxdyC/fTTGNSiK24sZTlJV6sVBHUdfatoSt/X/DnJVje/b+rdvN9dEdPbzW13bPb3CLNbynB53K30PXcPoG9jXG+INBl0m5ADebby5MMvqPQ+4/XrXR6bci53Si5ScNGJH80COZf4GVjjDYOOo71vtYw39nJY3sZ2t2K7WQ+o/xBxW04KrHzPMhiZYKr5dV/Xb8TyB4yKhYda6fW9AuNMlZJUO0H5JAPlceoP8ASudlXGa8upTcXqfWUK8asVKOxWr0n4Zf8gXVf+vmH/0F683r0f4Yg/2Pq3/XxB/6C9GH/ixMM0/3Op6Hb2X/AB9x/WvELkHc3+8f5mvb7M4u4/8AerxW5aPewDHG44yPc12YrdHiZG9J+qM5hzTKstGjdJ4wfRsj+lC2E8n+q8qT/dlXP5ZzXnuL6H1HPFbuxVIoq1Jp97CCZLSdQP4vLOPzqvjnFS00WpJ7MbSU/bSFaVh3G0lOIpDSGJRRRQMKKKKACiiigAoopKAFopKKACiiigAooooGFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFAgpaKSgBaKKKACiiigAooooAKKKWgAoopaYgpRRSgUCHfwN9DX1D/wAsof8ArjH/AOgivl8A7G+hr6gJzFAf+mEf/oIqZDizh/i2P+KMT/r+i/8AQXrxXvXtXxaZl8GoVOD9ti/9BevEuaIjkaq3Sw6OLO2JDTndcv64J2qPbufeus0OGXTNCQyYg8397KzkR5yeMueeFwcAcZ61xmlxx3N7BDMzrEzfOUQsdo5OAK9Bh81iZbTSlJ27lkvZPmbLYUY5PdfTpXpYZX975Hz2ZtQSguru/wDh3/Ssio14DI0duLi4kbqLVPLAYsVGZH+YguR9KZM09mzXMcFhp32WNmLzSGaXa2Ywp9eQSPp70XUv76KK/wDEH2e23ZYRcNiM7QwPJ3M+4/QZribmTfcSSb3kDOSHf7zc9T71VSpyoxwuGVb0+ev5K+/RnRXUtktpeQ3Go3mpGCARL5KBYht+4SwzkZY9fT6VHbWt7pej30M+n2cEhhMvn3LDzCp+UBR68Hj3qjaahdXcEekQx5Wby4QiEKGAbPPHU561qXVhIpvLt47G3Ivo4czu0skRUjkOeo5yfas1aXvL+tzplF0/3cnu0/ytorW69GOvpLm7W+X+1Li7lkjhiUWduVibJ+4/pjPrzmuf1WGS2v5IZ3nd48DNwpD9OhBzWjrGtXkGozxR6p9ojmmSWV7YBFJXA468jA746VWvdd824vzBGzpdgIJLk75VUDGM+/6VFSUXdN/1qbYWnVhZpKzXp/Kuy8+hFp11p0VjfJdxBp5YwkLFN2zJ5I9COtVNQhtILxksblrmAAYkZNuTjniq9Ga53K6sz0Y0+Wbkm9enTp/l+IUYzRSgVBqaWgeH9R8R6mmn6ZB5szDJJOFRR1Zj2FdP4v8ACsvw7fSLiy1Sc38yyNJNH8gUgjG3vjk9etafwNbb4k1PP/Pjn/yIKb8UL7+0pNOu5wMG4KlR2XC8fpU31KS0M34feH7XW72fVru73PYSrI1uV++TkqxbPTcDkY7V0Gp+Lby5uTaeHbGW9kBw0ojLj3x2A9z+Vc74ZFlpHjDWtD1K7a30+WOaGaQNtO2Nt4wfcKR/wI1avPi7fWsy2vh7T7Oy0yH5Y4ZYQxceren4fiTSbGVI/A094CLjSm05uzLdq4/FDn+dLceCdX0y1ea01tRGgJYMzx4HrxkVp2nxahuONX8OQMx6y2UpiP8A3ycj9a0R448H30ZR7m9sty4ZLq28xfplDz+VGoaHn8lt4hQkrOJgO6So2fz5rOvPtrTbruNw4GMlMcfhXosml6PeMzaV4j0qQEEiKSbYfw3c/nWdceHNYDHyrZbhRzm2mSUf+OnNUmhMx7DU7aP4e6hp4uUS5fUoJvLPVowhBI9cHFc2Zptx/fN19a1tR0C6tZGdoJYATyskZXB/Ksp7eRDyufoaLBcX7TN/z2amm5mH/LRvzqLNLjNArFuWdW0pUaVWlabdtHUDbjn8apinCMscKpJ9AM08WlyekLj/AHhj+dPVkrlj1GADvmpEaBB80Jc+7kD9KmjsWxmW4toh/tSgn8hmpfs2nJ/rb95PaCEnP4tiqUWRKpHz+V/0K/2tF4SzgHuQWP6mmxSjPzVbW50qDHlaZJOwP3rmfj/vlcfzqxb6vp0reRqOkWq27HG+2UpJH7g5OfoapLXVoylOSV1B/ev8xmpaebAWt8kwDXJMkaAYKbSOc/XpVvQtLs/EBuY7nUng1F2zB5vKynvk9Sf881V8SXUUupLBbyiWC0hSCNwchgByfzNU7YMAjjgh8j8CKtuPtHZaGSjUnh0+a0n1/Ff8ENQsbnTL+Szu49k0Z5GcgjsQe4NLIlqY4zGXDFvnz0Ara+IIJ8Vyn1hiP/jtYaSFrba0IOMYf0pNKMnEuhUlVoQqvdpP7y/Z6ct9qUtpZSqVaIlWc/TjNRGMwaeJoYrhJbefDTKTtB9AegI4/OlBsJ7+IzKba3K4kKDODjqP0qa0kkax1C1h1Ly4cHbE6/64eo9DwK2SW3qZyclq9tN/ueqvf0Lenay6+Ijci+hbz4fLea/XeoBUfKcD2xmqcTKuny+VZt58FwGN1C+MKe36cGpBe3H2TTJ2060kW1l2BwgBk9FfH86nnW0Gt6jFqVtNZLJHkR2rb1Vxgj6qf0zTu2v66mFlGWi6dGvsu2ys9n6E090srTwpfM1ou28iW9iw07jGVzjn+tOa3la7aa2sQby8jW4tTYy58kfxZH8xUNo1xJFpAh1mITNutfJkUHyFJPX1U0+1tbuyhW5NnBJHZ3DW8jQyFGY9PmI7ZIwa0Tvv/X5mDShon5dr9P7u7S9fQ0oZoZZTElyk0RmEsQvQYZSHQlmD+m7261uPqv2KwlkIld4kWQQy/IxHALZ5BHI5X8RXNLcSWyJp1xK8LoTaSm8iDxxRscqQw6dB+eRV9Zd1pu2eVbzBvkSQywYHyuM4ymc5HbpW8JP5nnV6Ck1fVfn+W++n3mvcatb+JvDx02O6RJ2YvFDKQH8wdvfOf1rza6iZGdWUgqSCCOh9K0L+0/snVYo5ZPOtwyyCSNsblzzgjoRg9O9TeIyk1xNOWVbpHMc4HSUdUlH1XGffB71zVXzp3Vmj0sHBUJKMHeMtV5f8D8n66c4BzXpHwzYDR9WH/TxB/wCgvXnOQDyM16F8NR/xJ9VYHg3EIx/wF6ww/wDFR1Zn/udT0O4s2/0yP/erxK4A3E+5/ma9qsv+PuL614nPncfqf5114vdHjZFtP5FVutMJ9eac1MNeaz6pE0N1PbnME0kR/wBhyv8AKrX9sXcg23Biuh/03iVj+fX9azqcKak0RKlCWrRrQ/2TdHE0Utkx/jhbzEH1U8/ka1dU8A6vp+hRa2ohurCRQ4lgckqp6MQQCB/LvXLqxre0XxHf6ZthF1K9kx2zWrOTG6Hhht6dK1TUtGYTjKmnKN35X/pnPuhXtUZrW8QWaafrV3ZR5KQykIT12nBH6EVlGspKzsdFKanBSWz1G0UppKg1CiiigAooooAKSlooAKSlpKACilooASiiigAooooGFFFFAgooooGFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUCCiiigApaSigBaKKKACiiigAoopaACiilAoEJSgVJDBJPII4o2dz0VRk1YMNvbZEziaUf8s42+UfVv6D86tRb1IlNJ26leOF5SRGpbHX0H1PapCkUYO6Te3onQfj3/AApstw8o2nCoOiKMKPwpgNGiFaT3JAx2N2GD0r6cU5gt/wDrhH/6CK+YhyrfQ19NxPus7Rsfetoj/wCOipkVHc4v4tj/AIopf+v2L+T14pXtnxZ/5EkH0vYv5PXiWamJcjoPDdtIgkvFvY7RWIt9zgchhlyCemFH61qpqNiwZmmvtUkZC2whjEZD/q1IGBkf0rL0pbX+z026TNeXLkqXIwgO44wT7YrZnbVnUuEtLBVZpdpy5HkqPTggk16lJWgrf1+h89ibSrPm/NLb0vLz6FfzJ4EeWw0K3gCqkYlnwr7gNrDAPUs/Wq99bmeS207UdRtIUsIAq+UnbGTk55bgcetV7pLdHWK91ieSMtEXRDxhlLscD0YgetUlmsI1fZp8sx8p1LOTgMThH/z3NZykuv8AX3GtOk/iW/dL7tZP1+8lM+n+RbQte3jJEwkCIAvlsSNwHv75qd7y1trN549Hcs15uhnuRuBAwShJ5J/xp323UI/tUlvpkFsIvLjcuoBjPGPrknNVvETX9vfvZXsn3CJPLWTcoLKMkcDripk+WN1+X+ZrGPPNRfr8Xo9l6/1coahetqF7LdPHHG0hyVjXCjjHFVKXrSVyNtu7PTjFRSitkFJRRSKHUoNJ2HFHamI9F+CswXxjcQ8fvrGQfkymq3xAUnRYG/uXP/sp/wAK0fhdp9np9lB4qlkZZYtS+ySkn5ViePHT/eZTn2qh41dH0JlZ1DeerKCcFhyOB+NZ7s0WiOd8cDPieW4XpcxRzfmorHsrb7VdxQEkeYcZFafiO6F1Jps27cTp0Ib2IBH9KzLCfyNRt5T0SVSfpmmI1tH0AavrE+npc+R5UbOHZN2cEDGMj1rWm+FviXyhPZwwX8R6GCUBv++WxUvhSPyPHdxE3/LSGQD34Vv6V7T4ewNOYf3ZD/IV1KmnR5utzxp4ypDHex+zy3PnK/8AD2q6Z/yENMu7b3lhYD88YrM4DZRsEf3TX0V4v1e6glhsraZog675CpwTzgD6cGvHbtzeyFrqOKRsnnylB/MAUfV24qRvHHJzcEtjn1v76NSq3U209V8wkH8DxSjULr+JwfqorTfT7Rv+WW3/AHWIqE6RE33JZFPvg1LoyWx0LEwe5ntcs3WOL/v2KaJT/wA8o/8AvitRdCU9blv++P8A69SpoMI+9PKfoAKFRqdiXiaK6mLvfOckZ9DilwD94j8a6eDRrDIBgL/7zk10vhzRLRbwslpCFRSTmMHnt1raOFm92cdfNKVKLlZ6HAWekXd8QLS0mmz/AM84ya0T4N1iNBJcW62yE4zM4B/IZNezW6hIFUDA9BwKwvEzA+TEB6sf5VtHCxvqeOs8rVJpRikn8/8AI8kv9PFjeC3aQSFkDZUY9f8ACqEibXI9DW/r0f8AxPQP7sS/1rCmYNIxHcmuOrFJtH0uGqOcIt9URgVbgceWi+p/rVU9DVm1T54SxG0Mpb6Z5rON76G9S1tTZ8fSbvFtyB/DHGv/AI6KxI3n+zMq/wCq710HjiKB7+DV7ecyx6krOvGAAuFHvWDEzeQQB8p6nFazX7yRxYJr6pTSWyS+a0f4mjb3959sspTYiZkBVI9h/egjGKS0ubNLtZtQ0omJpn8zYCBg/wAKj/ZNQwXDJdRO88kKxodjL1HFW0DPp1rONYjSb7Xxbv8A8syT/rD/ADrVNvr+XkTOKXS19NL+fb+vwK+NKbTLhvNnjvRLmGMjKsme59RWlFcP/bMDW/iGGZ57co814uVQf3Gzmm2NrfXlzq0UF1YTNIrLMzgfOOuU/H0qNYZV0nSLqTSoZYRNsVwwzcc8Iw7dDTV9/wCt/Ixm4ttN3+7qr9Uu23zZEILg6ReQfZ7WZNPl3NOjgNgk5x/eU/pUs0NujXCm1vrO3ltEnREfcrH+83+zk4HpQ/2VZ9XtH0SZZHGYVX5ja4559vf0ptjJaxy2zR6tcWZNoyTSSoWXPZF9j+mKB3k038/wT6N9V29O7kju2lDousgedaKZxPF/FH92Mevsa2oPMjke6NtAzMkc8j6dOYmSNvl2behOeeayIrudbZS81heRwxJdOsmAxx8vl57mnz3OmWd0LW+0yewnw5laCTPDDKdDzjj8q0jJJXb/AK/E5qlNyfKl91vL/C+y69C1rzW8+nsZHCXMTD5JIBE+7OHHy/K3GCcelc3fXKzwQnnzVTZISc7sH5T+XH4Va1e9M0gt7e+murYYk3S4z5jD5ucZNQaoN0wuPszQJPGsihujcYJHtkGsqsua9jswlL2cYqXr/wAC2nqZo5r0X4cjGgamQcH7XD/6A1edDrXofw+bboGo+hu4v/QGrLD/AMVF5l/uk/66nZ2c2LqPI5z1rxefcPvDgk4PbrXsFmS12n4/yNeP5KLweD1B6Gu3F7o8XJFbn+X6lVqZip2RJD+7O1v7hPX6Go9hyQQQR1BrzWj6dSGYoxUwiJ7Uvkn0o5Q5kRCtfQNPGp6nFC5228f724kPRI15Yn+X41TtLCe9u47W2iMk0hwqj+Z9AO5rR1C8g02xbR9OlEocg3lyvSZh0Rf9gfqa0iravY5q83L93D4n+C7/AOXd/Mo6zfDUtWur7G0Tyl1B7L0A/ICs01I7ZqM1nJ3dzppwUIqK2QlJS0lSahRRRQAUUUUgCkpaSgBaKKKACkpaSgAooooAKKKKACiiigYUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFAgopaSgBaKSlFABRS0UAJS4oxTlBJAAyT0ApibACrkViFiW4u3MEDfd4y8n+6PT3PFTeVDpYDXCLNedRA3Kw+7+rf7Pbv6VSnuJbmZpp5GkkbqzVpZR33MOaVT4du/8Al/n9xNNfExmC2QW8B6qpyz/7zdT/ACqpmkzRUOTe5pGCirIKUUlKKRRIPuN9DX0vZtu0nTn/AL1nEf8Ax0V80p0Ir6M0aXzfDGiyA5DWEX6CiWxCfv2Oc+KnzeBpe+27hP0+9XiO2vc/iSm/wHf4/gkhc/QPj+teGE80kaM6HTLu7OnW8A1GC1hBaMZA3YZssee9E0mnTKHuL26vJmhVgA5I3s2WXjgcdvWsqzktVjPm2zSvtcZAzycbT+HNayahcW6y3EenCKGKaEtuIXBT+HHqTzXdCd4pP9WeVUpcs24rr5Lr331GLcR25d7PSsJGsj5lHIDjap9wDn8allXWbhXg8mODcYbUoq/e28jB9upqk+tyvDNHll3RrGhXHADFjnjnrVJ7u6kYsbmXJfzCd5+//e+tS6i7lRoTbu0r+d32f+Zo6qtxDaTPNqDSz3Ny6SxqRtYJgBsducVikknJJJ9Sa1b+2zpNlfRadJBGQUkuGORM/r19jz9ayieaxq7nThrcnzfb06CZozRikxWR0i5NBJJ5PbFFWfsF2ZmiW2lLp94BD8v19KaTZLkluV85xk9KXgCrL2YiIE88SHHKo29h+XH61BKsQUiMOT/eY4/QU2mhKSex6B4enK/BnX9jFWh1GF1I6jJj/wAK8/ubmS7naaZ2eRjyxrq/DF6reAvFOlsy+Y629zGn8TBZAHI+gwa5AjDfjWaNWOmmaZIVbGIU2L9Mk/1qMAUlBNMDqNP1qKDxBY6wWYRxqI7kAZKjBUnHcc17X4SvY7u1maGRZY2KujqcgjGK8M0TwrqOtaPPqGlZmuLaXY9uBy67d2V9T1+Xvjip/Dfi7VPCV6z2eNjHE9pMDsb8Oqn36/Wt4VfccDzcRgVOtGunqtPVf0z1jxim3VrZz0aHA/Bj/jXlU5xI/wDvH+ddvqHjnRvFtlbPE5sr+BjutpyBuBxna/RuQOOD7VxN3E8d3IjAghjwa7IzUqSseeqTp1583WxDViGAtG0rMkcSfelkbaq/j6+3Wo41jAaWd/LhjGXfGcewHcnsKx9S1KTUJFAXy7ePiKEHIUep9WPc1nKagjphTlVlaO3V/wBdf69dsX2ljj+0kz6+S+PzxVuNA6CSORJYm4EkbZU/4H2NcWwZWwykH0IxV3S9Tk0y581BvjbiWInhx/j6HtUQxOvvLQ0q4FqN4O787f8AAOygjGa6zQYhHaNJjl2wPoK5m02XaxS2zeZFN/q2/ofQjuK7WygWGKOIdEFenG1rnyWYVLR5epeXhAPauX126QXkskjBI4VALMcAVPrXjPTNJ3RRuLu5H/LOI5Cn/aboP515jrWuXOqXDSXEmctuEScIp/r9TWE68Yeprl2XVq0uaStH+tiLVr9brUbi5jztc7UyMHAGBWUae5YgM3fpUdeVOTk7s+4pQUIqK6C+tAbByDSUYqDQ3/ETZ0fw9F3WyLfm5/wrHjYLFt3EcdK0/EMwb+zIAQfs+nxKwHYnLYP5is1bhkj2hR90rmt5WU2cWGi1RWnVv722XYroJPBK8qSbEIIkTIXjpjvTbf7HNDBHLGodrnDtuIIT0PtSW1/m4tlFksxjBGwfx8UtvcQCOLztNZl+1EuVH3h/cHvVqSfX+tAlFrp9zXmTW1lp7TN9omkRftBjTy2BJ9O3T3oWzlOnLKtzJlbzyViGcBvUc9aaJNNbeHtZoybjIK/wx55XHrikdNLLuIrmeH/SVCbx0i7sfcVVo26Gd5X6/dc1mXUdK1famq5e5H2aaeSMkL7NnOeOaZZ399brYhre1uYLG4a3jQ4+ZmGME+ncGqjQ7GMljrIlEV6FgVjyc/8ALQg/4U57e/hjvA3lXNvb3KySyED53JH4855FaXd7r/P+tjm5ItWlZvzVvLy6O24+COOf7O1zobSxkzxboCMyyHJGB/s1n3q2ZhjnjkuPPZUDJMpIJC4chj6MMVfa4eC6aSe2uLYJeEyvA33Aw5Re2e/vUa3H2vT/ALML3JEUiiKYKNihlZRn1OD/AJNRJJq3X+vQ2g5KSl09Xbq/P9PyKtzM02n2kxAwm6DIQD7uCMnvw3ekuw50+zlacyKyOqof+WYDdP1zUNrGnmSeZGsiiF2Ad9uCBkEep9u9Jf3iXkvmR2yQZLEhe+WJH5Dj8Kxvo2zpUfeSS216eZWr0HwCD/wjd373q/8AouvPQK9I8CgL4Ufjlr5zn6RoP61eGV6qObNXbCS+X5nSWh23APorH/x0146xJQfSvX4eBO3923lP/jpryEj5F/3R/KunF7o8vJV8b9P1IGGTVq3dXwk4LDoHH3l/xFVyOas2qFpFUKWZjgADJJ9hXFHc+gn8J0eg+FLzXbsW9nGJMjdvzhQPUntWvq/w41PSlWSYwC3/AI59/wAkf17/AONdR8O5IPD6yRanPDazXgXy4nf5hjP3uwznvWz8QNasI/C9zbLNFLNcBVVUYNt5B3HHTpXQ7qajbQ8xVFODmp6njOo6hBaW0mn6SGSKQYnuWGJLj2/2U9u/eueY4q5eNmRsVRasKjuz0cPTUI6f8OITTaWkrE6hKKKWkMSiiigAooooAKSlooAKKSloASilpKACiiigAooooAKKKKBhRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFAgpaSloAKKKSgBaKKKAClpKWgApcUCpEQseKaRLdhmMCtPH9jxBv8AmIOMj/p3U/8As5H5D36FnbfZ45NQlUEQECJWHDyHp+AAJP0FUJXd3Z5GLOxJZj1JPU1rbkV+pzt+0ly9Fv5+X+f/AA5GTk5J5NJmlNNrI6EFFFFAwpRSUooAmj6ivf8AwjN5/gXQ5M9LbZ/3ycV8/ocGvbvh5P53w/slB/1NxLH/AOPE/wBardGLdposeOY/P8D6wmMlYA4x/sup/wAa8FPWvoXXYftXhzVYMZMllMAB67CR/KvnsgYB9alI0vqWLJmWUKhwXIXJGepH+FX9VkuFtlSS5V1kmctGqADIOM1mQ5DZwSAwzj61ZvvK8uMw28ifMwd2zhjngD6Ct4ytTaOecU6qZTxS5Ip0UbyyLGilnc4UDqTVi5sZrKUw3SGKQAHaSDwfpWai7XNXOKdm9Qkvkk0mKz8uUSJKzlzKSpBHAC9B9aqlOcDn6V0tp4etL7Rrdvns7l5fnubtgkTL6KDy3boOvU1BqGl2WiSSFlm1FVlMauP3cOR2JGSx9cYFaOnK12ckMVS5nCF73en9afiYUdvNPKIoInlkPREUsfyFXhpK25/4mN7DaHvEv72X/vleB+JFJNrV3NCYI3W2gP8Ayytl8tT9ccn8Saz8AdKz91banR+9lu7emr/y/B+pord6fZtm0svPcdJbw7vyQcfmTUV/qt9qTlru5eTP8OcKP+AjiqeaTNDm7WGqME+Zq77vX/hvkLnAxSZpTjHvSVJsKkkkTbo3ZTgjKnB54NSWlrNez+VAoZwjPtzjIUZOPwBqKnwzS206TwO0ciHKsp5BpDTIyvAPrSU+SUynlEU99oxn8KkSzlezluwB5UTqjHPOWzj/ANBNIDvPhFr1rp+sXOlXJ2nUAnkMTx5i5wv1IJA9+O9dZ4u8N6J4hv2hu9thqJA8m6JCCcEcAnoT1GDzx1rxJSUYMrEEHIIOCK9V0jXz400UaPqPya5bRiS2kfj7WuM/99Y6+vX1qWik9Dhdb8H6voE7pdWzPGvPmIMgj1x6e/T3qhBql1AioJfMjXoknzAfTuPwrrJNSv4k8j7RMioSPLLfdPfg9KyLuCG6cvJbxbz/ABp8hP1A4NaRbjsZzjGatJGPeahcXoRHCqin5Y0GBn19zW14d05Fk+1XCBihwoPQH/61VFtY4eVXB/vZyRW41xbWNsqZ2qi8Dv8AU0Ntu7CMYxVkjl9YYNqLnPYVSqa/kWa7aRDkECoKRRraJr95ocrNb7JEfkxSjK57MPQ1Y1DxXq+pqUuLxljP/LKH5F/HHJ/E1g5pc1aqyUeW+hzSwlGVT2jiubvYnMrFcfdWmDDMFH51EWp/KAgfePU+lTe5vy2FncFwo/hGKipQKkEWYWlzwpA/Olqx6RRHinMNjFT1HFIGIIwBkUoBJy1Axyt5kgMjHBPzN1NBxk46U7aSuQvA703FUQLFI8Mokjco46MOorRtRKbaAx36KxuciNh9w/3yfSsyrFn5ZuUEsbSqTgIvVj2q6bs7GdWN1c0/9PSKc+dBIPtiFsj7z8YI9uRS6hLNAJHuba0cm8DsFJyxAGVHt/jVKeK3iiuWNrPHIJcRblIVehwf1qlJK0srSP8Aec5PFayqWVv66nPCipPm/S3bsy4l3ZTyTCWwKPNLuVoSTsXuoFSn+zxFMIbueIGBWCEHEj56fToao21y1pcpcRhS8eSAw46YrWdL5In8xbaVU04DIONseePq1TB3Wv5FVUoNWenr/nfyLey5UzmPVIp1S5hfc4DB3IHOfQZx+FNuHvLa2mkuLS1mjhebcwbBLMQp49ASDis7UoUiu7hJ7c28nloYY4eUB45JPbGfxrPLsch3ZgSTyc8nqa1nVtdfr/mY06HOlK/bp5d0Db1+WRSDgHBHtkUwjipppTO+9goO1V+UY6DH9KjxxXIzvi9NRqivTvBqBfB9seMvczt+qj+leaopJr1LwrAI/C+njP3kZz+Lk11YSN6lzx86qKOGt3a/U0ZXEelapJ0KWUvP4YryllG3ngAV7DcaU8/h/UWklitIpoPLE9w21Bk889+K4C5vtE0ViulwjUrpf+Xu6XEan1SPv9TW+Is5bnDljlCm2ottmbZ+HZ57f7beSJp9l/z8XHG7/dXqxqY65Z6Yph0KBkcjDX04Bmb/AHR0QfrWNqOo3epXJuL24eeTsXPT2A6AfSqm6uT2ij8J7Kw0qutZ38unz7/PTyNRdSk3Fy7MzHJZjkn6mhtTl3Z3ZHQqehHoay99G+l7WRt9Xh2LNyAVEseTGxxz1U+hqm3WpobjymIYbo3GHX1Ht7jtTZ4jDJtzuUjcrDowPQ1EtdTWHu+6yCilIpKzNhKWiikMSiiigAooooAKKKKACiiigApKWkoAKKWkoAKKKKBhRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQIWiiigAoopKAFooooAWikpaBDhWjpaQyXcUcz7I2dQz/AN0E8ms0Gpo5Cp4rSDszOpFyjY9V8eeGdG0zwzBLZYidZRsHmbvNyOSfU4AORXlUq7WNaU1482jwncT9mkaNgTnCt8y/qGFZbvuOa0qyTOTCU5Qi031/r/P5jDTaU0lYHeFFFFABSigCnEDt0oEx6da9c+Fc2/wtfW2eYbwP+DKP8K8iXINejfCa9xc6vZHrJbpKPqrf/XFXHXQ5qz5Updmv8j0cr5hMTHiQFD/wIEf1r5wkDRyNGwwUJU/hxX0U0oU5JwRyB3rw3xDp7xeKtRsreIsy3LlVQZOCcj9DTdOSQqeIhObSfTcx0OHBPat62sf7VgSC2mO/LusJyx47YHOeetZ62VnaODf3BkbvBasC30Ln5R+Gatr4kurVPK0yKLTouMiEZd/95zyf0FXTaj8RFdzqJexWvfp/wfkvmbnh/wAJf8Ta1GsTR2YY7kgLZlcjnoPu/jVPxDf2ljrd0ulWybhIc3M48xwRwdoPCgduM1Fp3iNXmsYbsm0jtmc/aYCd/IOOueOeetBXw7LPA8t1cujwu05GcrJxjt3ya291xtB/ecKVVVuaum9Oi03f6LZ/5GJPdz3MpluJXmkPV5GLH9afFesqxRSlpbeOQOYC2FPr+dVcUhNcvM0et7OLVrF/Ubywu7q4mhsTCJFAiCuAFI6kgDHPoKpyJGNnlzB8rlvlxtPpUdAJB4ocru7HCmoJJMSiiioNAopVO05wD9RQaYCUtJmu78KfCrVtdjS+1Fv7M09hvDyD95IvqqnoPdsfjSbsCVzhc+ldh4I0z+1pNY8L3aNBc31mJbYSqVIljO9eD6gn8DXT6hrfhDwDbbPDGmxahqJyovbr5wD3IPf/AIDge9eeXHinWLjxCmvz3rPqEbq6S4A246DA4x2x6VLbZSSRly28sE7wzI0ckbFXRhgqw4INdTYWj33hOO/tZGivtFmJEicN5Wd3HuuSR+NbXiK1sPHemDxFosaxakgAvbUHktj/ADtPccHkVjeBNVSzv59NuhgXRAVXGAWGQVP1BI+opaDNvU9+rQyXckSxapCu67jjHyTr/wA9k/DBI9Dmudck1011b3GlxQXcRO+wkEO8jOU58tj68ZQ/T3rBvGhe4d4I/LjY5VP7ue30Hb2q0SzLuJvJGWRyPYcVmXN1Jcvl2OM9M1tSGsK5k8ydiOg4FAkRGgGiikUFFFFADlODnv2pT8sfu1Ii7mA7Ushy3sOKfQnqMye3WrdwggsoYOskh8xvYdB/WlgijtwJ7gZx91O5/wA/pUElxJJcGctiQnIK8Y+lVay1IvzS02Q1TgdKliKbiSRkA4BXOTVu3vbO7PlalCFY8C4Tgj60anos2nIk4cTW8hwsg7HqAf8AHoapR05o6oh1FzcktG/x9CmRx14pppu89zQGBqLmqQtPgZ4545EfYysCGx05602lDbSOM89KFuJ6qxc1C6laaWI3HnRs4clQAGbGM8VRNWtRcSXRdYPJQgAL24FVRV1HeTIpJKC0DHNX7T7LJA8JsjJOYzsdT0Oc5P0FUgKlEeLd5VnCuGC+WCdzA9T9BiiDswqK6saOoQ2rxXD21rdo8ToPnBwo2jO7Oe/SshlNX5tUuZ7aTfcv5k7YmjCgKVUDb+uarom8gdSeAPWrqNSehlRUoRtIZI6yupjiWMBFUhTnJAwT+PWnrHnrXTr4UnnjivNSeDR7QRKu+4G1mwOyDkn64pj63o+hNjQ9P+1XK9L6/GcH1SPoPxocLasyWJU9Kau/w+b/AKYuk+ELy8g+2XTR6dYgZa6uzsXHsOrV6Ja3WlaFp1tBZIb14olVZ5lwh46hf8a8gvtV1DWrkPf3ctzK52rvbhc8cDoPwrvppSZ3Xsh2DHoOP6V14ZRk2eXmPtFyqVuvy2F8VaxdX3hy7mupWfzLiKJAei4+Y4HavOZpCTXaeK5PL8PWER/5bXMkv/fIx/WuIlIzWeIdpWR0ZXG9JyfVv8NP0IWPNMzSk02uJntIXNJmikpDHZq7bqLqzkt/+WsIMsXuv8S/1H0NURU9rcG1uorhefLcMR6juPyzVReupFRNrTciNNNWtQgFrfzwLyqOQv8Au9R+hFVTSkrOxUJKSTXUSiiikUFJRRQMKKKKQBRRRQAUUUUAFJS0lABRRRQAUUUUDCiiigAooooAKKKKBBRRRQMKKKKACiiigAooooAKKKKACiiigAooooAKWkpaBCUtJRQAtFJS0AFLSUUALTgaZmlzTEW7S4SKRllBMMq7JQOuPUe4PNR3EDW8pjYhu6sOjDsR7GoQatQ3CPD9muMmPOUcctGfb1HqKtO6szJpxfMiqaSpZ4HgYB8ENyrKchh6g1HioaNE01dCU7FKFp4Q5A7ngU7CbGBant7We7nWC2heaVuiIuSa1E0aOwiW41uZrVWGUtUANxKPp0Qe7flUN3r0j27WlhCmn2jfejiJLyf779W/l7VfKl8Rze2dR2pK/n0/4Py+9EX2e3szi7kEkg/5YwsDj/eboPoK6r4f6qR4rtrcCOCGeOSLy41wCSuRk9SeK4YYrT0O6+w63Y3ecCG4Rj9M4P6E1UZ66EV6PNTlfV2PamPGK8t+IUctt4kdlZkju4I5CFOAxA2nPr92vUbgeXcSL23ZH061wfxNt/MtdPvB/A7wt9CAw/ka1q/CcODa9pF9zz0tRnNIaUVyHtjhxW/oWo3kkqWMC25It5Y1MpIG1uT9fb61z9Ic1pCbg7oxrUVVjyseSPu56cdaWOJpZUjTlnYKPqatQ6gscdqjWkDfZn3ZI5f2NTBZXeO5ieKI3NwMKo4Tnj8PamoKXUUqko7q39f0ynJZ3ERmBiLCBtsjKMhfTmmzW01u+yaNo3IDbWGDg9K2J4L2P+1IvtMZK7Gk+XBcY4x6UXVvNcz2ck15DM06rglcbR15/wAa1dHtf+mYxxG12rfPsn/mYWKK1LvTkAv5ftMe62dcIq8MDjp6YrLBB71hODi7M6YVFNXX9dRaSlIpOlSWWNPsmv8AUra0QZa4mSID13MB/WvfPiQ8kOlWtpHI0cBLGRVOAyqAAD6gdcVwnwa8LjUtZfXbggw6c4WJP70pHBPsoOfqR6Vqvr7+I4tTilffLp2qTIuT/wAsXJ2fgCpH5Vn1NLaHk2oXrXt2838PRB6L2qr1rS1/Sm0rVJIVUiF/niJ7qe34His6mIvaRq11ot+l3aPhh8rK3KyKeqsO4P8A9etvVRa+IVbVNPAhuhzLDnnP19fRu/fBrmoFDyhW6EEfpSwzy2k++Nijrwfcen0phc9J8M+IIvEGmTaffDdfJEVmU9biLuy/7a9SO+M+tc5ewvZXUlrKcsh4bsynow+orBW8kS6ivrNzb3MTBsoeQR0Irsw8Hi/SvtEQSLULYfvIxwOfT/ZJ6eh4oWgPU55zkGsAitaaQ2sjRSgrg4IPVfY1lEjNNiQlFFFIYUUewqVYgg3SH/gIosJtIYGwuF6nvUqKsHzvy/ZfSmO+4KwAUg8Y9KjJJOT1p3sK1x0kjSNuY5P8qbRRSHsKK6aFvP8ABrRMc7FYr/wFsj+tc0ozk9hWppszS2625B8tXbPvkf8A663oys2u6OXFQ5op9mmSaRr0dlbGyvbCK9ti5YBgNy564yK3R4W0bXbX7VoV4IHxloJMkKfQjqv6iuKCndgZPPFa+hXMmnatbXMcfmsrbdmcbgeMfrVUp392aujnxWHcb1KEnGW/k/VPT5lG8tJdPvZbScBZYW2sAcjPsahxmuk8dLbS6pb3dq6v50JDspyCVYr+fb8K5sCs6keWbidGGqurRjUejf59QO5sBmJx0yaULk8nA9cU4LVqx0+61GbybO3knfuI1zj6noPxpJXZrKairt2RUwc4FbkWlamNHWM6a5W4uAY3CZdiARgAc4px0rS9N+bVb7z5R1tLEhj9Gk6D8M1uN42lGgyxWEUdkm0ptSX94hJwDnqSRz2+tdFOCV+ZnnV8ROfL7KN1ffZfL/PVGUfCyWKCXX72PTlxkW64kuG/4COn406PW4NMtnl0LT0tArBBd3P7yeQnP3cjauMc49qyoPs84mmuJ2WRQGUFd3mnPIJp+rs8zeVbzCe0tQMFBtVS3bHt0otZXX/BB03OfLUd/wAF/wAH5tkN3qN3eL51zM0zbz88jbmyR055xx9Kos+5jQeDyMH3qPNYSk2ehCEYqyRq+HYBca/ZI2NolDnPooLf0rtd2Bnv1Ncn4RjZtQuJ+0UBAPuxC/yzXWxRGWRI+7sF/M16GEXuNngZnK9a3Zf8H/IxvHEu2bTrXP8AqrQMfqxz/SuRc810PjG6W48S3hX7sTCJf+AgD+ea51jXHXd5s9LLocuGgn2v9+v6kZpKU0lc56QUlFLQMBThzx60gpw4BPtTQmX9YG64gk7yWkLH67cf0rNNaWs/LeiHp5EMcX4hRn9TWaaqp8TMaH8OPoJRRRUG4UlLSUhhRRRQAUUUUAFFFFABSUtJQAUUUUDCiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKBBRRRQAUtFFABRRRQAUUUUALSg0lKKYiaKZlUowDxnqjdPqPQ1ILXzMtbkuB1Q/eX/ABqFBk1uaRoolgOp39wbPTojzKPvyt/djHc+/atIJy0OatUjSXM3/wAH5dyppmkXeqTGO2jG1BmSVztSIerHtWhJqdhoYMWjAXN3jD6hInC/9clPT/ePNM1TxEL+H7DDAbPT0OUijOSx/vSf3jWO8TbS64dP7y8/n6Vo2o/Cc0YTrO9ZWX8v+b6+m3qRzSyTSNLK7SSOcszHJJ9zUdBpKwZ6CVtBQcU8MSMDjNR09OtCBntlld/b9I06+zn7RbIWP+0ODWX4ys/t3hS8VRl4As6/8BPP/jpP5VD4Euxc+Emt2OXsbggD0R+R+ua2JHRh5cnMcgKOP9k8H9Ca7H70Twqa9nKy+y/6/A8RPWnKpYcAmpLy0ksrye1l+/BI0bfUHFRCuI97daDijDqpHccUn4UZoxTEG0mriR20Vl+8Eq3KzAMCpwF/lmorVXe4jWOPzX3AhPXHNaM9zdzQX0RtAqs4eTHHl8Dt+Ga2pxVmzCrJ3S/UilOnNdTBWlEXlgxnnO78ajWOz8iA738wkebgZwParrz3j36TCz/eSQbQoOdw65/+tVCa8kTS7e3MIUBmxJ3YZ5H51pKyu3+RjDmdkvLr5MSea2hM8cDzNHIoAAIAPruqrLcSzBNxGEGAcdvrXbfD34djxmk95d3UlrZQOIgYlBaRyMkAngADH512HhqD4f2y6hLpWi3N/d6Y2HFwgllcZxvVSduMjBOBiuWdRvY7YUktzy3R/CfiDXiDpulXE6f89du2Mf8AAjgV2tr8EdWkspHvNTtoLoxkxW6KX3N2BbgAe4z1rqtR8UeL9Rj8vTNPttKhxhWmcPIB9Pur+VcQ1vr3hXXLXWr25a6+fBkeZpME84OeQDz096jU00Kvw08Rv4T8VPZ6gWhtLs+Rch+PKcHCsfocg+xNdT420v8A4RXxiuvQLjTtVBjvEXor8ZP6Bx7hq5X4lWtvNqUHiOxANrqi5kA/gmUYYH6jB/Ot7w74g/4S/wAET6DeuJNQsEDRbzkzRr0P1H3T7EH1pDK/iTSE1fTtke03MOWhbs3qv0P88V5m4ZHKspVlOCCMEGu80i/a2uBpN2xAAH2aRv4l7KfcdB+XpTvEHhhNTVrq2AS8HUHgTex9G9+/f1piOChYLMpJwM1NcxYYN3x+dRSxvBK0ciMjocMrDBB9CKcJi8Xlv25VvT2piI84q1pup3OlX0d3ath04IPR1PVSO4NVMUUAdNqb2niS7We2jeGOKIPcOepPZfcjpnuPpWXM1ta/LHEu706n8SaqWt9PZsxib5XGHQ9GHvQ0kUzbn3Ix68ZoQMHumfjAHsBUJOTmpNkP/PX/AMdNNPlj+Jj9BimIWAqrMSQDjgmkY4BBO5j1OelMJz2wPSii4W1uFJS0UhhQASQAOTQAWOAMk1aji8oZb738qaVyZOxE6hECDqetXI3Frpmf45Scf5+n86rIn2icL27n2pt1L5suR9xRhR7VafLqZtczUX6iQjL59Ktxyvbq0y53j5Y/948Z/Dn9KrxAqFGMs3bua1/7FmEccmp3EWmW4Gf3/MjZ/uxj5j+OKcE+hnWqQi7Sf/B+XUjn8OeIIbdTPp9wY0BICjdtzyeByKr2miajeKZVh8mBDh57g+XGv4n+ldBD4tXSbUWmjiecL0nvnzj/AHUHQfU1p2mo2fi4NFqenZkhj3NLvyq/Q8Ff/rV0KlCTsnr/AF1PMli8XSi5TguXut7f4W/1+RzMf9g6eMs0mrzj+FcxQD8fvN+lQ3+vX97F9m8xba0HS2tl8uMfUDr+Oak8S6Rb6Ncwm0ufOhuELoCclRn1HBB7GsYNurGbcW47HbRp06sVW1l2v/lsvkiRWxx2q3AslzbvaQWglldhJ5ijLBVHT6VSp8V1PbsWglaNiMEqe1TGVnqdE4trTckiupbZGSNhtdlZgRnODkU77QJpGmmZ/NeXexXpj/HNJ9ptpImD2gRlQLHsY4z3ZieSaimWFY1aKZmYnBRkwQMDnP1z+VVzNLfQlRTeqsyUvH9juGeQGZyoClck+pz2qlzSsegpRjqazbubRjynX+E7cQ6PJOR81xPge6oP8WP5V0umkLeCZ/uQK0rfRRms22tTY2Fpad4YV3f7zfM36tj8KmvZxZ+FtRuCcPPttk/4F1/SvXpr2dJHyGJl7eo7fadvv0X4HB3U7XE0k7nLSsXP1Jz/AFqoankPNQGvJlufWQSSshppKU0lQahSgUCpEXJppCbGhatWESyXsYl/1SfvJD/sryf8Pxq3ZaPdXzbba3kmbGdsaFjj8KW7tzp9s1u6lZ5sGQHgoo6Kfcnk/hW0abWrOadVP3E9WZtzM1zcSTv96Vy5/GoDT3HNMNYs6YpJWQlFFFIoKSlpKBhRRRQAUUUUgCiiigBKKWigBKKKKACiiigYUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQIKWkooAWikpaACiilFABTlFAFa2jadBKsuoaiWXT7YgPt4aZz0jX3Pf0FVGN3Yxq1FTjzMl0zS7eO0GrasWSyBxFEpw90w/hX0X1aoNU1m41WdXm2pHGNsMEYwkS+ij+tRarqc2qXXnShUVRsiiT7kSDoqj0/nVAmtHK2kdjCnRcpe0q/F08vT9X19B5bNIHKNuVip9QabmkrO51WJvOV/wDWxgn+8vB/wNIY1b/VOG/2TwahpaL9w5bbClSDhgQfenLxQkrqMA5HoRkUAgnkY+lGganZfDq+261PpxbC31uVUZ43r8w/rXXht33h9a8s0m7bTtTtr6Nvmt5Vk+oB5H5Zr1fVWSK9ZocGKdRNGR0KsM/zzXRCXu6nl1YWr6dV+K/4Fjz3x3aeTrq3SrhLuJXJH98fK38gfxrma77xbafbtDaYLmSzcSf8APyt+u0/nXAkYrnluelT+BIdiigGlNBQ6N3jkWSNirqcg+laNz5cEshe/lK3Ee47VBLn3HYYrK3EdK2fD3hTWvFE/l6XZPKgOHmb5Y0+rHj8Bk1UZ8qsRKnzO5n/ANp3O+NkkZWRdobjOKfY6Xf6zc+RYWk93MT92FCxH1x0/GvX9E+C2lacgutfvDesgy0SHyoV+p6n9K25vGGheHrb7DodnFIE4CQKI4R9Wx834Z+tQ6kpbmipxjtoeReGde1bwF4pEN0ZoYYpfLvbRm4KnqcdMgcgj0rrfFhXwV8RbLxNZqG0/URuuFT7rhh+8x/vAhh7g1y3xBvJ9X1RdZlijR5FEcgiXAyPun344yfQVsQ3TeKvhULRzvutJYxqTydoG6P/AMd3r+FQ0aI2dZ1O/ttRns4ZgIlOYniHLxkZVs+4IPFclq2tWiK6TTedIRyud2fxrFN/ruu2lvapHNPFZwiAGJD9wElQ5HHGcDPanR+FL94zJO8Vuo67myR+XA/OmtiWhBra3WkXelzHZE7iaDIyEYdvx5H41nabfXOlX8N9ZymOeFtyN/QjuD0Iq+9jo9luEt5JcsBjEXGD/n3rLnQRsMHIIyDTt3C/Y7a+e08Q6et7ZRhJAcmHqY2P3k+ncfh71VsfEstuy21/ukiPCS9WHsfX+f1rm9K1STTLwSjJjb5ZE/vD/Edq2tVtY5wt1DiS3uOcjpn+n+OaAZr6ppthrkImEiiXGEuE5z7H1H6iuKvtPutOm8u4jxn7rDlW+hq1BdXmkz/JIdp/EMPcd63Ytasb+2MN5Cu1uo+8uf5g0WFc4+itu/8AD5UGfT386Lrszlh9D3/nWIRg4IwR1oGFFFFACUUUUAFLSU5EaRwiKWZuAAMk0AJUsFtLcMRGvA6segrWtPD5RPP1BxEi8lN2PzPb+dLealbKghs4xtXocYUfQd6aRLdiiY47ReuWPfufpVWSUyew9KsQWd3qMreVG0pH3m6Kv1J4FWVtdNssPczm9kHPk2xwgP8AtSHr/wABH41fK36GMqkYu277L+tPmV4o5CotoI3knl/hRSWx9BVv+ybaz+bVb1YmH/LtBiSU+x/hX8T+FQXGtXcsbQwBLOBuDFbrt3f7x6t+JrPU4+lHNFeZKhVlu+X01f8Akvx9TbbXDapt0q2SwB483O+dh7uen/AQKxpJHlkaSR2d2OSzHJP40MS56gfWk2t1xkeo5pSk5GlOlCnqlr+P37jlb8K1hfy2Ph+S0UgNePlj329/6D8TWTGu9wvqeaW4maaYtn5QML9KcZcqbFOmqjSey1/yLFnbvqNwsTzbQi4BJycegFWpvDt9GCYlWcD+4cN+RrLRtpzgGr9vrN3BhY5dyj+CT5h/jVQdO3vEVVWTvTat2ZRkEkUhjkVkYdVYYNIG9a6i11O21NfIu7XJ/wBob0/PqtUdW0SOCFrmz3BU5aJjnA9QaqVF25ou6M4Ypc3JUVn+Bj1Pb2sk5TBQB2Cjc2Ov/wCqorUxfaEEwJTPIHer8yxQQM72WxjllzjjPAGKmEbrmNqkmnyrco3TCS4dgEAzgbBgYHHFWdCshf61a27f6svvk/3F+Y/oKoA113guyxb3moMPvYt4/wAfmc/kAPxopR9pUSMsXV9hh5Nei/I6Bn852kbqxLGsrxrObe007TAeQpuJR7twP0zW1a25mvIoR/GwB+neuL8Sakup69d3KnMfmbI/91eB/LP416WJlaFj57AU+fErtFX/AEX6/cY7GmYBBOegpzUjjaoXHPU15R9SiOgUtFIsUCpouGyaW1tZrpyIUyF5dycKg9STwK0Eu7TTQPse24uh/wAvLL8kf+4p6n/aP4CtIx6s56lS3uxV3/W/b+rHpHw+1nTtBsZrfVJo7Oa4KuhfO4rj+LH3fUZ61x3jzULHVPEt1d2ODE+0bwMbyBgt+Nc2bqQyNI0jM7HLMxySfUmopJmfqa0lOPQ56eHlGXM2ROeaYaUmm1zs9BIKKKSkMWkoooGFFFFIAooooAKKKSgAooooAKKKKACiiigYUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUCFpKWkoAKWiigAooooAKKKKAFFKBSCpFHNNEtlixs5b+8htIADLM4Rc9BnufYdau61eQySR2NkT9hsspD/00b+KQ+7H9MVZ0SLybDVNQU4kgtxFER/C0jbc/98hvzrHeLYMVta0fU4k1UrNv7P5tb/c1b1ZAaaae1MNYs7UJRRRQMKKKKAHAZOBSimilFAiVGxXpWhXZ1TwbaSk5m06Q2snrsPKH+leZjiuw+HmoImsS6TM22HVIjCCeiyDlD+eR+NaRfQ5a8dFLtr/mdBiFw0U4zFKpjk/3WGD/ADz+FeY3trLY3s1pOMSQOY2+oOK9JcOrtHIu11JVgexHBrl/GdgfNt9TQcTDyZf99RwfxXH/AHyaiR0QOZXrSEnOBSdK2fCmgS+J/EFrpcWVWRszSAf6uMcs35dPcipuXY9B+HPw70i90SHX/ECmUSktDbyNsiCA4DN65PbOOld/r2tL4XsIUs9OBQkpGFASKI9gQP5D061zfxSf7N4Vt9A0sxRedtHlFsfuU6AfUgdfQ1yXhL4hSJH/AMI/4qzNasPKWab70f8AsueuOmG6r7jpG5Zpan4g1DWHze3LOoPyxjhF+i1lzSxRRmWaRUQdWY4FWPEOmTaLdBUcS28uTDL6j0P+0O/5jrXKGQtfSRznfKvzIzc5U+npirJG65rEM9q9tDC7q+P3jAqOO4HU1Y8Aak1vq09gT8l9AVC9vMT50/kR/wACrF1OUyXJB6LxUFhetp2o295GPnt5VkHvg5xQ0CZsnW7vw3Nq+mWap5F6VPzrnZg7lYds4JFZE17eag/72WWdj2JJH5dK0/Fqx/2qtxGA0bdPQqOV/wDHSKW6vbKG4cW7J5ROUWPGADzj8KFuDMtbG5fqgQf7RxS3Nk8cAy4YqM8DtViS+dx+7CRj1Zsmq4lPmhpJt+flbnsadhXKePWtLTtVks4XtnG+3k6qf4T6is0rhiM5wetLSGbsnkXcJAYMvqOoNY8yPBLjkMOhHcVGjtG25GKn1BqybtJ4/LuU6dHTqPwp3FYbDqE0R+8w91OKsSCO9G8kb/746/jVBkA5Uhh6ikVmjYMpwRSAWSNonKMOf502rhkW7h2kBZF5FVDwcHg0AhtLRilCkkKoJJOAB1NAyW2tZbu4SCFdzuePQe59q6NlsvD9qMASXDDr/E/+C022iTw9YmS62pdSj7rct/ugDnHqeKyJdSBmaZIw8zHJmmAYj6L0H61fLbcyc7/DqPkGoal/pFw4jgzxJKdkY+nr+GTTPN061+4j30v96TKRD/gI+ZvxI+lVJp5bmTzJ5Xkf+85yaYF7npSvbYXI5fE/kv8APf8AItzX9xdqFmkxEv3YkAVF+ijiqzPmmls0lDbZUYKOiQHmnIowdxIz6U3FL060i2KUA4Ein6nFEZ2NkfoauWmh6pfkfZdPuJB/e2EL+Z4robH4d6hKA17dQWo7qv7xv04/WtIUpzfuo5K2Mw9FfvJr9fuWpybuWYnGM+lLb2893KIreGSZz/DGpY/kK9E/4RLw3otsbrUXaVE6vcPhSfQKvU+3NYmo+OGjja00C1TT7fp5ioA7fQDgfqauVHk1m/8AM5aeYPEO2Gg35vRfq/kZknhqeyjWTV7mHTVPISQ75mHtGvP54rPuJLBBss4ZXPeac4P4KOB+JNV5ZZJpWlldpHY5ZmOST7mmgVi2uiO+FOe9SV35aL/P72WBez7du/A9hWv4emMjyRSSyMQMhGbKkdDxWD0qW2uXtbhJk6oc49R3FaU6nLJNk1qKnTcYljVLIWN48S/6tvmjP+yf8OlR3N21zFErsSyjDE+3ArZ1OAahYCaMjKL5iMe4xyP8+lc6BVVU4NpbMnDyVSCct0GOK9J060OmabbWLDDxJmT/AH25b8uB+Fcj4U0z7drSSSJugtB58vocfdH4tj9a7khnYseWY5PuTXTg6e8zyc2rpyjSXTV/p/XmJc3Q03RL3UekgTyYf99v8K80I28ZrsfHd15LWejxn/j3Tzpsd3bp+Qz+dceqtJIqL1J6nt71GJnzTsaZVS5aLqv7WvyW3+fzBMDLtyF/U1CzFiSepqy0bzP5cCM2OgH9aPJt4ObiXzG/55xHP5t0/KuZps9VSS9SCKGSaQRxRs7HsozVxbe0tObuTzpB/wAsIW4H+83b6CoJLyRkMcYEMR/gj4z9T1NVyaLqO2o3GUt9F/X9afeWLq9luQIyFjhX7sMYwg/Dufc1XzSZpKhtvVlxioqyHZpCaSkpFWFzSUUUDEopaSkMKKKKYBRRRSAKKKKAEopaKAEopaKAEooooAKKKKBhRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFAgooooGLSUUUCFopKKAFooooAKUUlLQAoqWIZYCoqkjbDA1S3Ilsei+BPClxr+nanAHWKBxEDKwzh1YsBjvwTWH4r8MXXh7UWtLja3G5HXo6noRW38P/HC+HFnt7mBpreYh/kIDKwGM89QRS+MNZbxhci6sEy8Mez7KT+82gk7h/e9wORXWk36HlSlGnK73b17Hnki4NRGp5Tlj7HB9qhIrlkepF6DaSnYpMVJQlLRiigYUtJSigQ8jDEVNBLJBKksTlJI2DIw7EHIP51EeQD7YoBIqiHqj1S+uE1KC01uAAR6jFvcD+CVeHX8+az7y0/tPTriwON0y5iJ7SDlfz5H/Aqo+BLw39peeHHOZHzdWWf+eij50H+8v8q0FBxkEih6k01yrl7HmzrhiGBUg4IPUGvSvg5qek6fJrAu8RXCwCYTE9Yl++o984Pv+Fcn4v00wagt/GuIr3LNjoso++PxyG/4FWHbzNbTrKh5U/mO4qGrm6djvNX1mbWtVn1CbKmVvkT/AJ5oPur+A/XNYesWYvIfNjX9+g4x/GPT/CpVuInhEyt8hXdn2ohuVljDqchuRTETaHrV1quiHRpX3y2w8yENyXjUHIHuoz9VyOwrJ1pHQRXSHDIdpI9D0/r+dQ3kkmm6pHe2jGJw4kjZf4XBz/n61r6jJDqtmbi3QLHcqWEY/wCWTjqn4Hp7EUh+Zy8kxlYsepOaZx3oooA2Lxhd6HazE5eJfLb/AIDx/IrWdY2M+o3sdpahDNIcIHkVAT6ZYgZqzYyhrKa3PQMHH4jB/pWeCB1FAHXD4WeNCv8AyBH/ABmj/wDiqB8K/Gf/AEBH/wC/0f8A8VW54B+Kk+ktHpWvSPPYcLHcN8z2/wBe7L+o/SvbIJI7iFJoZElikUMjoQVYHoQR1FTdlWR87H4XeMx/zBJP+/sf/wAVSf8ACsPGeP8AkByf9/Y//iq+jSo9KMAdqV2FkfOA+GHjTP8AyApv+/if/FVU1bwL4n0Wwe+v9ImhtoyA8mVYLn1wTge9fTR/CmtHHJG0ciK6OpVlYZDA9QR3FF2Fj5IGQfQ0da9J+I3wyfRTLrGiRNJpv3pYBktbe49U/Ud+Oa83xVrUl6AODkHBFOkHmDco+Yfex396bwO2aN7YwenoOlMQAKvLkn2X/GtjSZUtoZL+RREifLHt+8x+vXPb/wDVWTEhmlWNSAWOMnt71LeXAmZY4siCIbY19vU+5oTtsJxT3Eu7p7y4aZ+M9AOw9KgpKKQxQaUnNJitvw94Zudcn3nMNmhxJNjr/sr6n+XeqjFydkZ1asKMHObskVNK0LUdZZxYwb1jxvdmCqufc9/auhtfh3dtzd38EQ9IlMh/XArtrO0t9PtEtbSIRQx/dUevck9yfWps16cMHBL3tWfJYjO685P2Xur8f8jnbTwJotvzOLi6b/bk2L+S/wCNbVppenWP/HpYW0B9VjBb8zk1ZzSkqqM7sqKoyzMcAD1JrojShHZHlVcVXq/HNv5/oLyxGSW9M81z/iDxfaaNut4NtzejjYD8kZ/2iO/sP0rC8S+NWm32WjyMkXR7kcM/svoPfqfauNzXJWxVvdh957eAyZytUxG3b/P/ACLWpape6tc/aL2dpX/hB4VR6AdAKqU48IPc5plec227s+phGMY8sVZIKkA9e1NUZNKzdhQUxCcmjNJRSAvf2g40o2Y7vwf9nqR+dUuaM1p+HdMGraxFbuD5C/vJyO0Y6/n0/Gru5tIyfJRjKT0W7Ow8Mae2n6DGzria9xM+eoTog/LLfiK27YxwO93ccQWqGWQ+w6UM5kcuVC56KOijsB9BxWL411L7DpMOlx4E13+9m9ox90fif5V7OlGl6Hxj58ZiOXrJ/cv+Ajjb++n1O+nvZhh53LnPQeg/AYFRRzRw7jsMrFcDso9fc1C7ljljmmbq8hy1ufYRppRUUtCa4uppcqzbU/uKMCq+allbzEV+Mj5SAMdOlQ1MndmkEkrIM0maKSpNBaSiigAooooAKKKKQBSUtFAxKKWkoAKKKKACiiigAooooAKKKSgAoopaAEooooAKKKKBhRRRQAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUAFFFFAgpaSigBaKKKACiiigAooooAUUoODTaWmIsRzMvQ0/wC0PuDByGU5BBwQfaqoNLmqUmZuCZtLq0F58usW32k/8/URCTj6no/4jPvQ2hx3fOkahDef9MJP3Mw/4C3B/A1jbqM561XPfcw9g4603by3X3f5NE9zZ3NlL5V3by27/wB2VCp/WoSuK0rTxFqlnF5KXbSwf88Z1Eqfk2f0qY6tpV1/x+6FGjHrJYytEf8Avk5Wi0Xsw560fihf0f6O35sxcUYra+xaDcDNvq09q39y8tsgf8CTP8qT/hG7qXmzubG9HpBcru/75bBo5H0H9apr4tPVNfi9DGxTgK0LnQdWtF3XGm3Ua+phJH5iqOMNtPB9DxUuLW5rGpCavF3HIu5GXuPmH9aTFXLO2Z3VlGcH860r7wzqNhEJ7iynhic/I0kZANaKm2jF1oxlZsytOvbjTdQt761fZPbyLJG3uDn8q9N1UQXP2fV7FdtnqcfnxqP+Wb/8tE/Bs/nXmDp5Z5rsfAmpi/t7nwtcOAbgmfT2b+GcDlPo4/Ue9Q1Y2i7li9tBqthNpzEBpcNCx/hlH3fzyVP+97V5w6OjsjqVZTggjBB7ivSlUjO4EHoQeornPGGnFpV1eJflnbZcAdpcfe/4EBn6hqzZqjAgu2itJbc5KuPlP931qSxvfsr7Wy0RPI9PcVSooGbuoRx3Ng0iENt+dSO/rVTSLwQXPkOf3cpHXs3Y/wBKrWl2bclGy0TcMv8AUVWKgMQDkA8GgRZ1CDyL6VBwu7I+h5qtjFXr5/tNrb3XVsGKT6jkfmKo5oGS20mybrgMCpprBfMYjkE0wVNIioQoBYmhCZHnFdz8P/iPceFJlsb7fcaTI3KDloCerJ7eq/lz14chv7oFMOc0MaZ9aWl9bahaxXdnOk9vMu6ORDlWFTda+cvAvj298I3nlSb7jTJWzNb55U/309G/Q/rX0Hpuo2er6fDf2Fwk9tMuUdf5EdiO47VmWWqKM0maAF4OQRkHgg968b+I/wAMfsIl1vw/CWtuXuLRRkw+rIO6+o7fTp7HmjPei9gPkeg17B8R/hh5pl1vw7b/ADcvc2UY6+rxj+a/iPSvICMGrTuQ1YWNtiuR95htHtnr/n3plLQKYCUuKXFdf4Z8IGfZf6rERCfmit24MnoW9F9up+laU6cpuyObE4mnh4c83/wSp4Z8JyasVvLzdFYg8Y4ab2X0Hqfyr0WKKO3hSGGNY4oxtREGAo9qBjAAAAAwABgAelPFexRoxpLTc+IxuNqYqd5aLohQaKMVnazrlnodsJbpi0jj91Cp+aT/AAHvWspKKuzjp05VJKEFdsuXl5bafaPdXcyxQp1Y9z6Adz7V5p4i8VXOtuYIt0FkDxFnl/dj3+nQVR1jWrzW7vz7p/lXiOJfuRj0A/r1NZ5rya+JdTRbH2GXZVHD2qVNZfgv+D5/cGaKM+1Lx6VyHtgxyRjsKbRRQA5TgE0lJRQAtFJS0DACvSPCukf2VoqySpi6vsSuD1SP+Bfx+8fwrlPCOirrGsL56E2dsBLP/tDPCf8AAjx9M16ZLmSRpG+8xycV6GCpXfO+h89nOLUYqhHd7kcSxLvmnYLBCpkkY9lFeYazqkmsapPfScea3yr/AHVHCj8q7DxtqotLCPR4m/e3GJLjHZP4V/E/yrgWNPF1Ly5V0IybDWi68t3ovT/gv8kNNNpSR6U01wH0CHKeoPQ0yig0DEpKWikUJRRRQAUUUUgCiiigBKKWkoGFFFFABRRRQAUUUUwCiiikAUUUUAFFFFACUUtJQAUUUUDCiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKBBRS0UAFFJRQAtFFFABRRRQAUUUUALmikpaBBS0lFAC5pc02imA8Gg4PUA03NGaBWLltqN7af8e15cQ+0crKP0NX08TaxgLJeeeo7TxJJ/6EKxQaerVam1szCdClPWUU/kdp4c8R20eq2suoadYGNJVLyRwbGAz14OOOvSvRvGPiLRZvDU8UdxDdvNgpHFICxwc59sV4VHKVOQasfbXx94g+tbxqJ2b6HFPCdI6Inu5bCVyRFdIT6SKw/kKrwyRW1wk9tNPHJGweN8DKsDkHr602dhOhmQAEf6xR29/of0qtzms5PU66cLLRnqNzdR65p0HiC1UAXB8u8jHHlXAHP4MPmH41WMdvNBLbXSlredNkoHJA6gj3BAI+nvXOeDPEEOkajJaagxOl6gohugP4P7sg91PP0zXS6haTWF9JaTYLRnhh0cHow9iOayZ0LY851TT5tL1CWznwXjPDL0dTyGHsRg/jVSu613Tf7W04eWuby1UmLHWWPqyfUcsP8AgQ9K4WpLDNGaKKAJo5f9HmhPRsOv+8P/AKxNQYpaKAFHFPL7mU+gqOpI0Ux7jnI96BMaWY98Uh9zTjtHakJHYUwErpvBfji/8H3++LM9lKR9otScB/8AaHo3v+dczSUmM+qdG1uw1/TYtR06cTQScejI3dWHYj0q9mvmXwn4s1HwnqYurN98T4E9s5+SZfQ+h9D2r6G8PeI9N8TaUuoadLuT7skbffib+6w9ffoe1Q0Vc1KM0wtSbqQyTd6GvM/iJ8Ml1QS61oMIW++9PaoMCf1ZR2f27/Xr6RRv20AfJ7RsjFXUqVOCCMEGhRkgDqe1eifF2TQJNdVdPTOq5/014iPLJ7AjvJ64/HmqPhzww1htvr5P9JPMcR/5Ze5/2v5fXp00qcqjsjixeKhhoc0t+i7kvhvwilnsvtTRXn+9HbnlY/Qt6n26DvXWFixJJyT1JqrG23ip1avZp04042R8Riq9SvPnqP8A4A+pFpqZY4ArkPEvjNYN1lo8gaTpJdL0X2T1P+1+XrRUqRpq7M8PhqmJnyU1/kvU1PEfiu20NWt4Ns98R/q+qxe7e/8As/nXm15eXF/cvc3UrSyyHLOx/wA4HtULMWYsxJJOSTzk0leRVryqvXY+1wWApYSPu6y6v+ugUlLmlyvofzrA7xtOBHOaXCn1pp4PFACUUUUDCiiigAp8UTzSpFEhd3YKqqOSTwAKbXeeAdA2D+27pOTlbVT+Rf8AoPxNaUqbqSUUcuLxMMNSdSX/AA7Oh0TRk0PSY7IYMp+e4cfxSen0HQfie9XLi8g02ymv7r/VQLnHd27KPcmrSjcwUDk1wHjfW01C9Fhatm1tGIJHSSToT9B0H417FSUaNO0T4nD06mPxPv8AXVvy/rRf8A57U7i4vb2W9uTuknbczDkfQfQcVSJqTzGTox9xUZKkklfyryJO7ufcQjyxUUtENNNpTSVBqgpKWkpDEooooGFFFFABRRRSAKKKKACkpaKBiUUtFACUUUUAFFFFMAooopAFFFFABRRRQAUlFFABRRS0AJRRRQAUUUUDCiiigAooooAKKKKACiiigAooooAKKKKBBRS0lAC0UlLQAUUUUAFFFFABRRRQAUUUUAFFFFAC0UUUCCiiimAUUUUALS5ptLQIcDS7qZS0wsPSRo3DqcEVI22QF4xjHJT0+ntUNKCQQQcEdDTTJa6i16F4W1H/AISTRho8rZ1TToy1mSebiEcmP3Zeo9q8+LBjkgA+o6GprK7uNOvYby1laG4gcPG69VI6Gk0CZ3kZIYMCQQcgjgg1zXinRlib+1LRAIZXxOijiKQ/+ytyR6HI9K7GW7t9e0tdfsUWMswS/t1/5YTH+If7D9R78VSQod6SxiaGVSksROA6nqPb1B7EA0tyloeb0Vp67o76PfeWGMttKN9vMRjevv6MOhHY+2KzKRQlFFFABT1P7sj3ptGeKAFPNJg0UUALiikooAWtbw54j1Hwxqa3+ny4PSSJuUlX+6w9P1HasnFbXhjwrqfirUfstjGFjTBmuH+5CvqT6+g6mhge9eFvFmn+K9O+1WTbJUwJ7Z2y8R/qp7H+tbeaw/DnhfTPCun/AGXT49zvgzXDgeZMff0Hoo4H15rXL461mWS78da89+InxFXRkk0fR5Q2okYmmU5FsPQf7f8A6D9eh8QviGmiRPpGkyg6kwxLKvIth/8AF/y+tcHoGgGBhqWoKWuGO6KN+dnfc2f4vQdupralSlUlZHLisVDDw5pfJdyTw3oL2jrqV+ha6PzRo/Jjz/E3+1/Lr1rpg+etQBiep5qQdOK9qnTjTjyxPjcRWnXm5z3JBQ9wtvE808ixQxjLyOcBf8+lVr3U7TSrX7ReyFQc7EX78h9FH9egrjLq51bxhqCwQxYiQ5SFTiOIf3mPr7n8KirWUNFqy8Ng5V7yl7sFu3+n9f5E/iHxfLqSPZ2O6CzPDMeHm+voPb865nNdLrPgu406zW6tZTdoi5nAXDKe7Ad1/UVzNeZW9pze/ufT4H6t7K2H2/H5hRiiisTuDFGPpRRQAfjQetFJQMKKKWgBKUCirem6dc6rfxWdqm6WQ456KO5PoAKaVyZSUU29jQ8L+H313UtsmVtIcNO49Oyj3P8Aie1eroqoqoiKiKAqoowFA4AHtVTS9NttI0+OxtR8ics5GDI3dj9f0GBT9S1K30fT5L655ROEQdZG7KK9mhSVGF5bnwuY4yWNrKNPZaJd/wDhzM8W66NI0/7NA+29ulIUjrEnQt9ew/8ArV5mwxwpyKn1DULjU76W8un3SynJ9AOwHsKqk1wVqvtJXPpcvwSwtLl6vf8AryFdHQ4dCpHYiozTt5znJz9aaTnmudnpK42koNJUlhRRRQMSiiigAooooAKKKKQBRRRQAlFFFAwooooAKKKKACiiigAooooAKKKKACiiigBKKWkoAKKKKACiiigYUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUCCiiigAooooAWiiigAooooAKKKKACiiigAoopaACiiigQUUUUwFpKKKACiiigBaWkooELS0lFADs0ZpKM0xGx4a8QS+HtTFysYntpV8q6tmPyzxnqp9+4PY13F7ZQxCG8sZTcabeL5lrMepHdW9GXoRXmFdR4Q8TR6b5mk6oWfSLtgXI5a2k7Sr9O47ikNGzeQQahZPY3eREx3JIBkwv2cfyI7j3Argr+wuNNvJLW5QLIh7HIYHkEHuCOQa9Hv7GXT7ryJWVwQHjljOUlQ9HU9waoanpcOs2S28jLFcRA/Zpm4AzzsY/3Se/8J56E0mNM8+pKluLeW1uJLeeNo5Y2KujDBUjtUdAwooooAKKKKAClorvPAvw6k1wx6nrCvBpfWNAdr3P09F9W/L1obsC1M3wX4FvfFU/nuxtdNjbEtyRksf7qDu36Dv6V7ppmm2GjabHp+m26wW8fRRyWPdmPcn1pYoYbaCO3t4khhiXbHFGMKi+gFO34qG7lWJi+OtcJ8QfH6aFE+laVIG1NhiSQci1B/8AZ/5deuKb4++ICaHG+laXIramwxJKORaj/wCL9u3U815xpeltGRqN8DJPId8cchyeed7Z6k9QD9TWlOm5uyMa9eNGN2SaNpDQMNQvgZLhzvjjfnbnne2ep7gfia6WOXzBknnvmqSsX5Ykk8knvUsavvAQZNevTgqasj5fETlWlzT3LvI5rP1bxDb6Opi2ie8I4hzwnu/+HX6Vl6t4rEQa201w0nRrkdB/uf8AxX5etM0Xwk9zsv8AU8+VJ86RbvmkB7sewP5n2qJ1XJ8tLcqGFhTj7XE6Lour/r+rFbT9I1PxTetfXcrCEnDzsOuP4UH9OgrvdPs7XTbQWtpEI4xye5Y+rHuadGFjjWNVVFQYVVGAo9AKfmtqVGNPXdnn4vGTxHu7RWyQ/cQcg4rkvEvg8Sh7/SYsP96W2UdfVkH/ALL+XpXVg04H3qqlONRWZhh8RUw0+em/+CeNEUV6H4k8Jpqge909VS96vF0Wf6ejfofrXn0iPG7I6lWU4ZWGCD6EV5FWlKm7M+0wmMp4qHNDfquwyiiisjsCkoopDClopQCTgdaBD4YpJ5UhhRpJJGCoijJYnoAK9R8NeHk0CzIfa97MB57g5C/7APoO57n6CqHhLw7/AGPGL27T/T5Fwqn/AJd1Pb/ePf0HHrXTxgsQBXq4XD8vvy3Pk82zH2n7mk/d6vv/AMAe0kcUTzSuscUalnduigdTXmXiXxA+u325cpaxZWCM+ndj7n9OlXvF/iUahIdOsZM2cbfPIP8Alsw/9lHb16+lcqTWeJr8z5Y7HRlOXeyXtqi957eS/wA2BNNJoJpM1wn0KQUlFFIYlFFFIYlFFFAwpKWkoAKKKKACiiikAUUUUAFFFFABSUtJQMKKKKACiiigAooooAKKKKACiiigAooooASiiigAooooAKKKKACiiigAooooGFFFFABRRRQAUUUUAFFFFAgooooAWiiigAooooAKKKKACiiigAopaSgAoopaACiiigQUUUUAFFFLTASilooAKKKKACiiigQtFJRQAtKDSUUAdp4S8RwTWyeHtZmEdsWzZXb/APLo5/hb/pm3f0PNa17az2d1Ja3MZjljOGU/zHqD2PevNga7jw14hh1a1g0PV51iniGywvpDwB2hkP8Ad/ut/CfajYNxNV0ZdbtxtKpfxriKQnAlA6Ix9f7rfgeMY4aWJ4ZHikRkdCVZWGCpHUEV6PdQzWk8lvPG0csbFXRhyprL1jSl1lPMXal8gAVycCYDorH19G/A9iCw0ziqKfJE8MrRyIyOhKsrDBUjqCKbSGJS0+KJ5pFjjRndyFVVGSxPQAdzXrfgv4fx6GY9T1iNJtR+9Fbthltj6t2L+3Rfc9E3YFqZ3gf4cD91q3iOD5Th4LFxgsOzSDsPRep78dfUTIG9OmBjjA9KrFyxLMSSTkknrSeZipKLO/FcT4+8eJocb6ZpcgbU2GJJByLYf/F+3bqeai8b+Pl0WN9M0xw2pMMPKORbD/4v+XXrXnOlacZ3+3XgLqTuRX58w/3j6jP5mrp03N2RlWrRpR5mLpOnOZBf3oLsx3xo/O4nne2evqB369Ou2WaQlmJJPJJ701suSxOSepNQXV9Dp52yfvJz0gBxj3c/wj9fpXpxjGlGx4NSc6879S8WSGFp5ZFihjA3yN0Ht7n2rnNX8QyX6G2tg0Nr3B+/L/ve3t0+tVdT1SbUCqO+Y0JIAGFz7DsKzzXNVruWkdjuwuCUffqav8g71v8AhzxPJpDC2uQ01ix5UfeiP95f6joa5+isITcHeJ21qEK8HCauj12KWO4hS4gkWWGQZSRejD/PapAa838P+Ip9EmKEGa0kP72HPf8AvL6N/PvXoVvcQXlsl1ayiWCT7rDjB7gjsR6V61Guqi8z47GYKeGnZ6xez/rqTg04Gog1OBroOBokDVjeIvDUOtxmeErFfqOHPCy+ze/o351rA07NTOEZq0i6VWdGanTdmjyG4t5bW4eCeNopYztdGGCDURr1DXdBtdcgG8iG7QYinx/463qv6j9K83vbK40+7e1uojFKnVT/ADB7j3ryK1F035H2WBx8MVHtJbr/AC8ivRS0CsD0BK7nwt4fGn7dQvk/0sjMMTD/AFP+0f8Aa9B269ap6Doa2ZS9u1DXPWOIjIi92/2vQdvrXSwsXbHLMx+pJr0MNh7e9M+fzHGuSdOk9Or/AK6F+JizhVBLE9PWuY8XeJwEk0jT5cj7tzOp6+qKfT1P4UeJfEn2JJNM0+TNwwK3E6H/AFY7op9fU9ulcVnHFVicR9iJhl2XczVeqtOi/X/L7xc0maTNJXnXPpLBmiiigYUlFFAwooopAJRRRQAUUUUDEopaKAEopaSgAooooAKKKKACiiikMSilooASlpKWgBKKWkoAKKKKACiiigAooooAKKKKAEopaSgAooooAKKKKBhRRRQAUUUUAFFFFABRRRQIKKKKAClpKWgAooooAKKKKACiiigAooooAWkopaAEpaSloAKKKKBBRRRQAUtJRTAKKKWgAooooEFFFFAwooooEFLSUUALS5pKKAO20DxDFq9vFpOs3CxXMShLK/kPGO0Up/u/3W/h6HirV3HNYyyw3aGB4f8AWK/G3/63vXAA4rRvdd1HUbC1sru4MsVopWPcBu29gW6kDtnpQgYmt6kmpXaukYxGu3zSMNIO2fp271WsbC61K8is7KB57iZtscaDJY1LpekX+uagljYQmWZ+TzgIo6sx6AD1r2Lwx4dsvC9mY7bE13KuLi7IwXH91f7qfqe/pSbsUlcr+EfBtr4VRbmUpc6qw+aYcpBnqsfv6t+XHJ6bzM1EWppfFQUWA2a4zxz41GiK+m6a4bUWH7yQci2B/wDZ/wCX1pvjTxqNCjbT9OkDakw+ZhyLYHv/AL/oO3U9q850uwbUJjcXRYxbiWJPMjd+f5mrhBzdkZ1akaceaQaVppvJDeXeWjJJAY8yt3JPp6nvW/uwrMzKqKPmZjhVH9Ki1C9tbFAr4LgfLCnBA7fQVzd7qE96371sRrysa/dX/E+9dt40VZbnlKNTFS5nojSvtexmKwyOxnIwf+Ajt9ev0rEZyc8k5OST3puaK5p1JSd2ejSowpK0UJRRRWZsFFFFABWno2uXWi3PmQ4kifiWBj8sg/ofQ1mUU4ycXdGdSnGpFxmrpnq1je22pWa3lm5eInDA/ejb+6w9ffvVgNXmOkavdaNeC4tmBBG2SNvuyL6Ef5xXoWn6la6tZ/arRiAOJImPzRH0PqPQ969ahXVRWe58ljcBLDyutY9/0Zd3Uoaog1OBrpPNaJQc1U1TR7TWrUQXI2umfKmUZaM/1HqKsA08NScVJWYRlKnJSg7NHl2q6Xc6Rdta3SYbGVYcq6+qnuKh0+6FlepcNEJQvY9R7j3r0/UNOttWtDa3iFk6ow+9G3qp/p0NeeaxoN3ol15U4DxvzFMo+WQf0PqK8utRlTlzLY+qwWPhioezqaS/P0OotbiK4hWWF96N0I/l9apax4i+xRvaWD/6SwKyzKf9UP7qn+96nt061zNveXNoJFgmaMSDDY/mPQ+9QcdqqeJbjZaFQy6Cqc0tV0/4IpNNoorkPUCkoopDCiikoAWiikoAKKKKACiiigYUUUUAFJS0UAJRRRQAtJRRQAUUUUAFFFFIAooooGFFFFAgpKWkoGFFFFABRRRQAUUUUAFFLSUAFFLijFACUUuKMUAJSVagsLi4hadU2wKcNM52oD6ZPU+wyagkVFbCOXA/ixjNFiVJN2QyiiigoKKKKBhRRRQIKWkpaAEopaKACiiigAooooAKKKKAClpKWmAUUUUAFFFFIAopKWgAooooEFFFLTASlpKKAFopKWgAooooAKKKKACiiigQUUUUAFLSUtABWloWhX2v6gLWzQAKN0sr8JEv95j/AE6noKseHPDN74iuSIv3NrGQJrlx8qew/vN6D88CvV7DT7PR7AWenw+Vbx/M7MRudv77t6/oOgqWykiTRNIsPD+nfYtPQnfgzzuPnnYdz6Adl6D3PNXS4WuZv/HOh6ZuT7SbuUf8s7Ybh+LdP51yeq/EfVbzKWCR2EZ6Ffnk/wC+j0/ACla472PTbm/tbKLzry4it4/70rhQfpnr+Fcf4i+IljFaPDokjzXTfKJ2jKpGP7wzyx9OMd683ubme7mM1zNJPIeryMWP5mmoqHmQkKOy9T7D/GmokuRZsrF76WS5uJCsKndLK7feJ5xk9zVm61rYvk2K+WqjAkx0H+yO3161n3FzLOFThIo+EiX7q/4n3PNQnPetVLlVomDpc8uapr5AWJJJJJPJJ6mkzRSVmbhRS0lAwopaSgAooooAKKKKAFq1p+oXOmXi3VrJsdeCDyGHcEdwaqUopptO6JlFSTjJXTPTtL1S11iz+0W3ySIP30BOTGfUeq+/51czXl1ne3Fhcpc2srRTJ0Yfy9x7VsR+M9VT/WJazf70O3/0EivRhi1b3j5uvlFRSbpO689zut1OBrkIfHQ6T6Wv1inI/Rga0oPGWkSAeYt1AfeMOP0P9K3jiKcupwVMvxMN4P8AP8joVNMvbeC/s3tLqPzIX6joQexB7EVUt9e0Wcfu9UgB9Jcxn/x4VfjZZuYmSUesbhv5VspRkrXucMoTpyu0018jzXXNAutFuAHzLbyH91MBgN7H0b2rL6V7FLbQ3Ns9tdQiSGQYdHHX/A+9ed+IvC9zpDtcQB57EniTHzR+z/49K82vh+T3o7H0uX5pGv8Au6ukvz/4P9I5+iiiuM9wKKKSgAooooAWikooAKKKKACiiigYUUUlABS0lFABRS0UAJRRS0AJRRRQAUUUUgCiiimAUUUUgCkpaKBhRRRQIKKXFGKYXExRinbaXbRYVxmKXFOxyB3PQVrWPhXW9QAaDTpQh/5aSjy1/Nv6VSi3ojOpVhTV5tJeZj4oxXfad8Nuj6nf/WO3X/2Y/wBBW1cx+GfBtsJvs0azsP3Y+/NJ9Ceg9+BXQsLO15aI8mpnNDm5KKc5Pt/mcLpfg7V9UXzRALW3xkzXJ2DHrjqafcf8I/oZKW4/tq8XgyyDbbIfZRy/4nH1qLXvFeo665SR/Jtc8QIeP+BH+I/pWGTWUnBaR+87KMMRU96u7f3V+r3fysvUsX2oXeoyiS6mMhUYVcAKg9FUcKPpVU0UlYnfGKirIKKKKCgooooAKKKKBBS0lFAC0UlLQAUUUUAFFFFABRRRQAUUUtABRRRQAUlFFABS0lLQAUUUUCCiiimAUUUUAFFFFABRRRQAtFJRQAtJRRQAUUUoGTjOPc0AArq9D8Hq9smreIbgaZpZ5TzDtkuPZAecf7WPoDWPZ6jbaXiS2tY7m7H3ZrlNyRn1WPoT7tn6VVvtRvdTumur66luZm6vK5Y//W/ClqPQ7a++INlYwLZaBp6iGEbYzICsaj1C9ST6k5PeuT1XxBqmski9vJJEzkRA7Yx9FHFZlFFhXDFLSZozTEOKMBuIOD0qS1gW4uFieeOANxvkztB98dPrUbMzHLMSfekBxT0FrY1H0w2U3l3EbbwM4boR2I9R79KnkiiuI9kqZA+6RwV+n+FVrHWmtoltLuL7VZg8Rk4aInvG38P06HuKvSIjxG4tJPtFv3fGGT2df4T+h7GtYyi9DnnGSfMY11ZSW3zZ8yLPDgfz9DVatsE8+/BB71UnsEf5oMI39wng/Q9qmUOxpCr0kZ9FOdGjco6lWHUGm1mbBRRRSGJRRS0AJRS4pyI0jBVGSewoFcbU8NpLMu/G2P8AvHv9PWrMNikeGlIkb+7/AAj/ABqySTyTW0afc551v5SobFP4XYfXmmNZtgkSKAOpIwBVuWRIV3SEjPRR95v/AK3vVCa4ebg/Kg6IOg/xNOSihQc5EWME8596XNJSVidA4MaVGKMGQlGHdTg/pTaM07isa1t4l1qzAWHU7gKP4XbePybNalr8QNVhOLiC1uR0OUKEj8OP0rlc0ZrRVZrZnLUwOGqfFBfd+ps6lc6JqRM1vay6ZOeSi4khY/hgr+AI9qxsUZpKiTu7m9KmqceVN289f+CFFFFSaBRRRQMKKKKACiiigAoopKACiiigAopaMH0OPpQAUYp20gdKAM0CuNxRin7D6UbTRYVxmKMU/FJt9qB3G0lP2n0pCKAuNopcUlAwpKWikMKKKKBC0oFAFTW9vLczpBBG0sshwqKMljTSJbSV2MVCxAAJJOAB3rWtfC2t3eDFps6r/elAjH5tiu08NeFIdIC3V2FlvsZGOVh+nqff8vWuj6nPWvQp4S6vLQ+Zxeecs+Wgk/NnBWvw6vpObu+t4B6RgyH+grYtfAOkQYM73F0f9pwi/kvP6101ArpjhqS6HkVc1xdT7dvTT/g/iV7DStP04AWdlBB/tIg3fmeavjLHnJNQSzR28LzTSLHFGNzuxwFHvXnviXxtNqIez01ngtOjSdHlH/sq+3U9/SqqVIUYmGGwlfHVNPm2bniTxzBp5e00spcXI4aU8xxn2/vH9K86urue8uHuLmZ5pnOWdzkmoiaZmvKq1pVHqfb4LAUcJG0Fr1fVik02g0lYHoBRRRQAUUUUDCiiigQUUUUAFLRVvTtLv9WuRb6dZz3c39yGMsR9cdPxoAqUV3Nn8HvGF0oaS1trQHtPcKCPwXNXP+FJeJ/+fnTP/Ahv/iaV0Ox51RXon/CkfFH/AD86Z/3/AG/+Jpf+FI+KP+fnTP8Av+3/AMTRdBZnnVFei/8ACkvFH/Pxpn/gQ3/xNH/CkvFP/Pxpn/gQ3/xNF0KzPOqK9D/4Un4q7TaYf+3lv/iaP+FKeKv+eumf+BJ/+JougszzyivQf+FKeK/+eumf+BJ/+JrL8RfDfWfC+mHUNTuNPWLcEVY5yzux7AbefX6CndBY5KloIxRQAUUAEkADk8Cul0v4e+K9XRZLXRbhYm6ST4iUj/gRGaLgc1RXoUXwV8VSLl5NOiPo1wSf0Wn/APCkvE//AD9aZ/3/AG/+JougszzqivRT8EvFH/Pzpn/f9v8A4mj/AIUl4o/5+dM/7/t/8TRdBZnnVFein4JeKP8An50z/v8At/8AE03/AIUn4p/576Z/4EN/8TRdBZnnlFegS/BbxXGuVbTpPZbkg/qorntY8D+JdBiM2o6RPHCvWZMSIPqy5x+NF0FmYFFFFMQtJS4zXV6D8NvEXiPSo9TsIrb7PIzKplnCE4ODxj1pAcnRXe/8Kb8W/wDPKy/8Ch/hR/wprxdj/VWX/gUP8KLodmcFRVvVNOn0jU7nTrkp59tIY5PLbcu4dcGqlMQUtJS0AFFFFACUtFIc4zQAtFdvafCTxZd2sNykNoEmjWRQ9yAcEZGRj3qY/Bvxb/zysv8AwKH+FK6CzOCorvf+FNeLv+edj/4FD/Cj/hTfi7/nlZf+BQ/wougszgqkhmkt33wyNG2MZU449K7j/hTfi7/njZf+BQ/wpT8HPF3/ADxsj/29D/Ci6CzOIF1OP+WrUv2qc/8ALVq7T/hTni7/AJ4WX/gWv+FL/wAKb8X/APPGy/8AAof4U+fzF7Ndjh5JpJQA7lsdM9qjxXbz/CHxlEMpYwTe0d0mf1xXN6t4e1fQn26pptzaZOA0kZCn6N0P50XuFrGZikpxpKBiUUoANdZofw28ReIdJi1OwitjbzFghknCE4JB4x6ilsG5yYFSLJIi4RyoPpXcD4OeLs/6qy/8Ch/hTj8HfFoH+psv/Asf4UKSBxbOH+0Tj/lq1OW8lQHks/YtyB+HrUmq6dPpGqXGm3ezz7Z9kmxtwz9aqgDqapSfchwj1QrMXYsxLMeST1NNrtbT4TeKr2zhuoYLQRzxrIm+5AOCMjIxx1qf/hTfi7/nlZf+BQ/wqeZF8rODpK73/hTfi7/nlZf+BQ/wo/4U34u/55WX/gUP8KLoLM4Okrvf+FNeLv8AnnY/+BQ/wo/4U14u/wCeVl/4FD/Ci6CzOCorvf8AhTXi7/nlZf8AgUP8KP8AhTfi7/nlZf8AgUP8KLodmcFRXef8Kc8XD/ljZf8AgUP8KX/hTfi4jiGyP0uh/hRdCszgqKsahZS6df3FlPsMtvI0b7G3LuBwcHvUUULzSpFGNzuwVR6knApgR0V3n/CnPF/QwWY+t0v+FL/wpvxcf+WNl/4FD/CldDszgqK73/hTXi7/AJ42X/gUP8KP+FN+Lv8AnlZf+BQ/wougszg6Su9/4U34u/55WX/gUP8ACj/hTfi7/nlZf+BQ/wAKLoLM4Kiu9/4U14u/55WX/gUP8KX/AIUz4u/55WX/AIFD/Ci6CzOBorrr34XeMbJWc6O06r3t5UkP5A5/SuXuLea0maC4hkhlThkkUqw+oNFxWIs1ZtNRvbJt1rdzQkf3HI/SqtLTTsTKKkrNXOls/HmtWxAmeG7QdRLGAf8AvoYNdlofjHTNWKwyD7HctwI5MbWP+y39DivKBTw3GK6KeInB9zy8TlOGrLRcr7r/AC2PcWYqcYwfoKTOfT8hXBeF/GRjKafq0uY+FiuW6p6Bz3Hv2ru69SnOFRXR8di8JVws+SfyfcXP0/IUbsen5CkpK0sjlF3f5wKwPE/hiLXI/Pg2xXyLhXPCyD+639D/AEreozUzpxkrNG1GvUoTU6bs0eK3FvNbTvBPE0UsbbXRhgqahIr1jxD4dttdt93EV4gxHNjr/st6j+VeYXtlcWF09tdRNFLGfmU/zHqPevJrUXTfkfc4DMIYuPaS3X9dCrRTiKTFc56QUoFAFbGg+HrvXbjbCPLt0OJZ2Hyp7D1PtVRi5OyMqtWFKLnN2SKmm6Zd6rdra2cXmSHknoqD1Y9hXpmheHrXQoCI8S3LjEk5GCfZfRf596uabpdnpFoLayj2J1Zjy0h9WPf+Qq1Xq0MOqestz4zMM0niXyQ0h+fr/kApRSUtdZ4wtV9Q1G00q0a6vJRHGOB3Zj6KO5qprmv2eg2okn/eTuP3UCnl/c+g9/yrzDVdYvNYuzc3km4jhEXhYx6Af5zXLWxCp6Lc9XL8rninzS0h+fp/mXfEPia612ba2YbRDmOAH9WPc/y7ViE0hammvJlNyd2fbUaMKMFCCskGaSiioNwpKWkoAKKKKACiiigAooooAKKKs6faS6hf29lCMy3EqxJ9WOB/OgZ2Hw7+Hsvi2c3t6zwaXC+1mXhpm7qvp7nt9a9403SrDRrFLLTLWK1t1/gjGM+5PUn3NM0rSrbQ9KtdMtFCw2sYjXj7x7sfcnJ/GrgaobKHA9qKTGelUp9b0q1kMVxqllFIOqPcopH4E0gL9Gazf+Ei0Q/8xnT/APwLj/xpf7f0X/oM6f8A+BUf+NAGjRWd/wAJBoo/5jGn/wDgVH/jSHxDon/QZ0//AMC4/wDGgDSzSZrOGv6Kf+Yxp/8A4FR/40HxDoo/5jGn/wDgVH/jQBenmitreS4nkWKKJS7uxwFUDJJr5v8AH3jCbxdrhmTclhb5S1iP93ux/wBpv04Fdf8AFvx7Hdr/AMI5pNwkkPD3k0bZVz1EYI6gcE++B2ryjdmqSEwzWt4b8O3/AIo1aPTdOjDSNy7t9yJe7MfT+fSsrbmvof4ZeGU8O+FIJXjAvb9RPO2OQD9xPwHP1Jpt2Elcu+Ffh9oXhSJHigW6vgPmvJlBbP8Asjoo+nPvXTHk5Jz9aTOaTOKgofSUxpUjTfI6og/idgo/M1Gb+yx/x+23/f5f8aALGaKq/wBoWX/P7bf9/wBP8aP7Qsv+f22/7/p/jQBazSZquL6z/wCfy3/7/J/jU6usib0ZXX+8pBH5igBetKAOffg+9NzRuoA8k+Kvw9tLa1k8R6NAsKoc3lvGMLgn/WKO3PUdO/rXkXFfWV7Zx6hp9zZygNHcRPGwPcMCK+TWUoSPTiqiyWgxjn0r6e8F2J0vwbpFkwwyWqM4/wBpvmP6tXzfodkdU1ux08DJubiOL8CwB/TNfVe1VGF4UcAe3aiQRFxTZLhbeJ5pDhI1LsfQAZP8qXOK574gagNO8CavcBgrtbmFPq5C/wBTUlHzfqF2+oahc3shy9xK8rZ9WJP9arUp44pK0RmFFFFMBaKSloAKvaNZHVNZstPUZN1cJF+bAH9Ko12fwnsPtvj+ycrlbRJLhv8AgK4H6sKT2BH0QVVRtUYA4H0FNzSF80grM0HZpc0x5I48eZKiZ6bmAz+dRm6tx/y8Q/8Af1f8aALGaTNQfa7c/wDLxD/39X/Gj7Vb/wDPxD/39X/GgCfNGTUX2m3x/wAfEP8A39X/ABp27IBHQ9D2NADs1HNDFcwvBcRpNC4w8cihlYe4PFOzmigDw/4nfDyPw/jWdIQrp0r7ZYc5+zuemP8AZP6HjuK846GvqTxJYpqvhrUrCUArNayDnsQpIP4EA18ugcAnuKuLuRITHBPpX0/4S01tJ8J6VZMMNFapuH+0RuP6k186eHdO/tXxFp2n4yLi5jQ/TPP6Zr6jLAk46dqUhxFpHlSFGlkOEQFmJ7AcmkrB8daj/ZngfV7rdhvs5iQ/7T4QfzqSj5w1K7fUdUur5z81zM8p/wCBMT/WjTLJtR1W0sVHzXM6RD/gTAf1qA4HArrvhZYC/wDH+nllyttvuG/4Cpx+pFaPRGa1Z9DJGkKiOMYRAFUegHAp4NN7UmazNB9GailuIYQDNNHED08xwufzpn2+z/5/bb/v8n+NAFnNGaq/2hZf8/tt/wB/0/xo/tCy/wCf22/7/p/jQBZzRmq39o2X/P8AW3/f9P8AGk/tCy/5/bb/AL/p/jQBaqG7u1srOe6f7sETSH/gIJ/pTP7Rsv8An9tv+/6f41zfxD1q0tvAmqmG7geWWHyUVJVYkuQp4B9CaAPneedrqeSeQ5eVi7H1JOT/ADroPh9YDUfHek25XcqziZ/ogLf0rmiMGvS/ghp4uPEt7fsMi1tdgOOjO2P5Kfzq29CEtT28tu59aM4pMgcUhNQWOzRmomnhjOJJokPXDOAf1NMa9tR/y92//f5f8aALGaAarC8tT/y9Qf8Af5f8ad9stR/y9Qf9/l/xoAnoLVCt3buQqXELE9AJVJP61JnnB4NAC4zWL4n8I6V4s09rfUIgJgD5N0o/eRH1B7j1B4NbOaQkmgD5V1nS7jRNXudMu1Cz20hR8dD6EexGCPrVGvRPjVZLD4xguQADc2SM3uVYr/ICvO60TuQ0FLmkopiHA11vhXxgdOVNP1Ji9p0jl6tD7e6/yrkKcDV06koO6ObE4aniKbhUWh7crB1DqwZWGVZTkEeoNFebeGPFcmkMtpdlpbEngDloT6r6j1H5V6NFNHPEksMiyRyLuR1OQw9RXsUq0aqutz4bG4KphJ8stV0f9dR9FFFbHCLWXr2hW2u2gjlHlzxj91MByvsfVfb8q06RmCgliAAMkk4AFTKKkrM0pVJ05qcHZo8d1DTbrTLx7W7j2SLz6hh2IPcVWArq/F3iKz1XbZ2kSSpC2ftTDnPcJ7epPWrPhvwWZNl9q8ZEZG6O2bgv6F/Qe3U968l0eafLDU+4jjvZ4ZVcSuV9u/ov6t1M7w14Sm1crdXW6Gxz94cNL7L7f7X5Zr0W3t4LS3S2tolihjGERRwP8+tSAYAAAAAwABgAegpa9KjRjTXmfJY3HVMXK8tF0X9dQopBTsZ6VseeJisDxH4rg0QNbQBZ74j7h5WL3b3/ANn86zfEvjVbffY6RIGl6SXK8hPZPU+/5VwbuWYsxJJOSSckmuGvire7A+iy7KHUtUrqy6Lv6+RLd3c97cvcXMrSyyHLOx5NVyaCaSvMbufWxioqyDNJRRSLCiiigApKWkoAKKKKAFooooASiiigYV1/wtsTfeP9O4ylsWuG9gqnH6kVyFeo/A60jfV9VvGwXhtUjXj++/P/AKDUsEezhsjmgmoi3pQGqSjiPi34ju9F8LxW9lM0M1/MYmdDhhGBlgD2zkD6ZrwRjuOcCvpDxr4OtfGemw28l01rPbOXhlC7hyMEMO4OB09K8/PwPvx012y/78yU0xM8uwPQflS8eg/KvT/+FIX/AP0HbL/vzJR/wo/UP+g7Zf8AfmSquhWZ5hgeg/KjA9B+Ven/APCkNQ/6Dtl/35ko/wCFIah/0HbH/v1J/hRdBZnmHHoPypPwH5V6bJ8EdVCEx61p7t2DJIoP44rndd+HHibQIGuZ7EXFsnLTWj+aqj1IHIH1FF0FmcriijNFMRf0LT21TXrDT1BP2m5jjP0LDP6Zr6p+UfKowo4UDsO1fP3wj0/7b48tpiuUsopLhvYgbV/VhXvoPGKhlIfmsvxPr8Phvw7d6tKgkMKgRxk43uThR9M9fYGtHOK8z+N2obNC03T1ODcXLSsPZFwP1ekM8q1vXdS169e71O7kuJGPAY/Kg9FXoBWZx6D8qWkrSxAvHoPyo49B+VJS0AGB6D8q2/CPiG/8O6/aXFpM6xmVVliDHbKhOCCOnf8AOsSt7wNp/wDanjbSLQj5Tcq7f7q/Mf8A0Gkxo+mTgMR6Gio92SWPU80u6oKINVv10vR72/cjbbW8kpz7KSP1xXyoW3cnqetfQXxV1H7F4AvVVsPdvHbj8Wyf0U18+d6qJMjs/hPp323x9Zy4ytoklw3HouB+rCvoRW4xXkXwNsPn1fU3HRY7dD9SWb+S16zupPca2JM15t8bdR+z+GbGwVsNd3W8j1VFz/NhXooavEvjZqH2jxRZ2KnItLQE+zOS38gKEDPOKKKK0ICiiigApaSigBa9a+Bun5fV9TYfdWO3Q49SWb+S15KK9++Ell9i8BQSkYa8nknPuM7B+i1MioncCgnFM3Uq/MQPXioKPEfjZqf2rxRa2AwVs7UEj0ZzuP6Ba84wPQflXQeOr4al431e6U5U3TIh/wBlPlH/AKDXP1aRDYuB/dH5UmB6D8qKKYhQB6D8q63wB4sv/D/iKziW5kaxuJlingZiUIY43AdiM5yK5Kt/wHp39qeN9JtmBKfaVkfjPyp85/8AQaTsNXPpYnkj0OKBTdw6+vNG6oLKev3iab4d1K9kxiC1kbBPU7SAPzIr5Z3cAegxXv3xYvzaeArmMNta7mjgHuM7j+i14CF9aqJMjt/hBpzXvjuG4IyllBJMeO+Nq/q36V78OK8q+B9iI7PVdUZeZJEtkPsBub+a16mWzSe41sPyK84+NmoeR4Xs7FWAa7u9xHcqi5/mwr0TrXinxr1DzvEtlp4bK2lruI9Gc5/kFoW4M835r1X4G2G++1bUmHEcKQKfdjuP6KK8qHNe9/CHTvsXgZLgjDX1xJN0/hHyL/6CfzqpExO7zSZpuaN+Kgs8Y+N1+Jtf0/T+q21qZCD/AHnb/BRXmRx/dH5V7H4y+GOt+KPFF5qsWoafHFKVWJHZ8qiqAM4Xrx+tYn/Ckde/6Cemf99v/wDE1SaJaZ5vgeg/KjA9B+Vekf8ACkte/wCgnpn/AH2//wATR/wpLXv+gnpn/fb/APxNO6FZnm2B6D8qXA/uj8q9HPwS17/oJ6Z/32//AMTSf8KU18f8xLTP++3/APiaLoLM85wPQflQMDsPyru9U+FGq6Pps2oXmq6YkEC7nYu/5D5eSegFcIcU1YTuLwa9w+C+mm08J3N8y4a9ujg+qoNo/UtXhuD19K+m/Blj/ZXgvSLNhh1tVdx/tP8AMf51Miom3SggUzdTXlWFGmk+5EpdvoBk/wAqko+efijf/wBo+P8AUmUhkt2W3X22KAf1zXJgD0H5VYvrp72+nu5OXnlaVifViT/Wq9WkQ2HHoPyowPQflRRTsAq/KwI4I7ivcvg3rF/qPh+8t72d547OZUgeQ5IDKSVyewxx9a8NxnivefhJpr2PgeKd1KtezvNyMZXhVP8A46aljR3macCBUINOX5mAJ4JxUlHhPxlv1u/HBt1ORZ2scR+py5/9CFcDWt4q1D+1fFOp327cJrqQqf8AZBwP0ArJq1sQwooopiClpKKYDga3vDfiefQ5fKkDTWTnLxZ5U/3l9/boawKUGqhNxd0Y1qMK0HCaume02tzBe2sd1bSiWGUZR17+3sfapDXlWgeIrvQpz5f722kP72Anhvceje/5130vibSotJXUvtG6N8hIx/rGbuuOxHftXrUsRGcbvRnxWMyyrQqJRXMnt/k/M0ri7gs7d7i5lWKKMZZ2PA/+v7V5/r/iW61+YWNjHIlqzbViUZeY9s4/9B/Oqt1ear4v1NII4yQCTHAp+SMf3if5k12+geG7XQo94Imu2GHnI6eyjsPfqf0rJznXfLHSJ2Qo0cuiqlb3qnRdv67/AHdyj4b8IRaaUvNRVZbscpH1SE/+zN+g/WunJycnk0lFddOnGmrRPGxGIqYifPUd2LSikqvqGoWul2bXd5KI4hwO5Y+gHc1TaSuzCMXJqMVdsnlkjgieaV1jjQbmdzgKPUmvPvEvjKTUQ9lpzNFaHh5OjTf4L7dT39Kz/EPie61yXZzDaIcpAD192Pc/oKwya82viXL3Y7H12XZQqVqlfWXbt/wQJpuaKK4T6GwUlFLSGJRRRQAUUUUAFFJRQAtFJRQAUUUUAFFFFAwr0H4O6wlj4omsJX2rqMHlx5OAZFO5R+PzAe5rz6nRyPFIskbFHUgqynBBHQg0mCPqzdgc0m+vKvDXxgjaBLbxJFL5iDH22BQ2/wD30459x+VdnB468J3Cbk8Q2a+0u6M/kRUFHRh6XdWB/wAJn4X/AOhi07/v9/8AWpP+E08L/wDQw6d/3+/+tQBv7qN9YP8Awmfhf/oYtO/7/f8A1qP+Ez8L/wDQxad/3+/+tQBulqQvWCfGnhf/AKGLT/8Av6f8Kt2GuaVqpcadqdpeMg3MsMoZlHqR1x70AaW40qsQ24Eg+oqHzBRuJoA8l+LPhG102WLXtOhWKG6k8u5iQYVJMZDAdgwB49R715ofavfPiVEJfh/qZb/lmYXXP97zAP5E14KoweauJLPWfghYFY9X1NlHPl2yHH1Zuf8AvmvVtwrjPhjbDTvANkSMPeyyXJHsTtX9FrqvNzUFFgvXiPxm1E3Hi2CyU/LZ2iAj/aclz+hWvZxmRgi9WIFfOPjO/wD7T8Y6teDlXunCHOflU7R+gprcTMSiiirJCiiigAr0X4MWPneKLq+K5FnaNg+jOQo/TdXnQr2j4N2AtfDN9qDDDXd2I14/hjX/ABY/lSY0ejbzShs1B5tBkOOKgo81+N2oBYNI0xW5YyXLjP0Rf/Zq8jzzXafFq+a88d3EIOVsoY7cfUDc36sa4wKT069qtbEPc95+FFkbLwHbykYN7cSz/gDsH/oJrtA9ZelWy6Xoen6cgx9ltY4z9doz+pNW/NqCy1u3EKOpOBXzf471D+1PG+r3QOU+0tGh/wBlPkH/AKDX0FdXq2Fjc3z/AHbWB5j/AMBUn+eK+YJJGldpHOXclmPqTyaqImMoooqiAooopgFFFFAC9uK+n9BshpXh7TdPxg21pGjf720E/qTXzt4V046t4q0uwx8s11GG/wB0HJ/QGvpNpQ7s/qSaiRUSXeKhv9QTTtNur5zhbWB5if8AdUn+eKN9cr8S9Q+x+AtQAbDXTR2y8/3myf0U/nUlHgTu0js7nLMSzH3PJpKD1pK0MwooopgKK9E+DNl5viW8vyvy2loVU+jOQP5Bq87r2f4PWH2bwtc3zABry7Kg/wCzGuP5samWw0eihiacGqv5lKZMCoLPMfjfqOBpGmKe0ly4z64Vf5NXk+7muw+Kt/8AbvHl5GDlLNEtl/4CuW/8eY1yCRtK6xoMs5CqPc8CrWiIerPoL4aWA0/wDp2Rh7rfctxj7zcfoBXVb8VStbddOs7ewT7lpAkA/wCAqBU3mVBZYWQkhR1PAr5z8f6gNU8c6tcq2UFwYkP+ygCD+Ve/3V4ljZXN85wtrA8x/wCAqTXzA8jyu0jnLOSzH3PJqoky2G+469q+n/D9l/ZPh3TdPxg29rGjD/a2gn9Sa+dfC+nf2t4o0ywIys91GrD/AGc5b9Aa+k5Jg8jOOjMSKJBEn3ik3VXElRXmo2enWpur+7htYFYKZJm2rk9B+lSUXN9G+sE+MvC/bxFpv/f/AP8ArUn/AAmfhf8A6GLTv+//AP8AWoA3t9G+sH/hM/C//Qxab/3/AP8A61IfGXhj/oYtN/7/AP8A9agDf30yWZIYXllkWOONSzuxwFA5JJ7CsP8A4TLwz/0MWm/9/wCvPPiZ47hv400TSLtJrVgHupomysh7ID6DqfU49KEgMf4h+N38T3/2Szdl0u2b92OR5zf3yP5DsPc1xeKcTk02tLWM73L2kWZ1LWLKwUEm5nSLA/2mAP6V9QnG4hPujhfoOBXgXwq0/wC2+PLOVhlLNJLlv+Argf8AjxFe7CTioluXHYn3YqlrUUt9ol9ZwTLBJcW7xLKwJCFhjOB9an31FOwMePWkM8M0fwNBea9PoWpaqbC9jbbEog3rLxng5HJHI9RXTL8E0Y/8jA2P+vT/AOyrR+IGhNNaxa3Zkpd2RG504bYDkH6qefoTXUeEvEsXiTQ0ujtW6i/d3SL/AAvjqPZhyPxHaqZJxX/CkYR18Qv/AOAn/wBlTT8EYs/8jA//AICD/wCKr1HeKTzKV2Ox5/pXwZ0a0uUm1HUbi/VTnyVjESt7E5Jx9MV6LGI4okiiRY40UKiIMKqjgAD0qLfRvpDJt1ZHinWl0HwzqGos21ooSsXqZGG1QPxOfwq7NdR20ElxPKkMMS7pJZG2qg9Sa8P+IvjlfFF6lnYMw0u1YlCwwZn6FyOwxwB6Z9aaEziqSlpKskKKKWgAooooAKKKUCmIUVqaLoN5rlzst1CRKR5s7D5U/wAT7Vd8OeFZ9YK3VwWgsQfvj70vsv8Aj0HvXottbwWdsltbQrDDGMKi9B/ifeuyhhnPWWx4eYZrGhenS1l+C/4Pl95DpWlWmj2n2a0QgHmSRvvSH1J/p0FXKTNFeooqKsj4+c5Tk5Sd2xaWkFYHiPxZBo4a1tds993U8rF/vep9vzpTnGCvIujQqV5qFNXZf1rXrPQrYSTnzJnH7qBT8z+/sPeuFjg1nxrqZlcgRpwXIIigX0A9fbqe9WNF8O3viK6OpanLKLeQ5aRj883svoPfp6V6BbQQWdsltbRLDDGMKijgf4n3rkUZ13eWkT15VKOWrlpe9V6vovT+vXseceI/CNxoq/aYHa5s8Dc+MNGf9oDt6GubIr29gHUqwDKwwVIyCPQ1574p8INYb7/TULWnWSIcmH3Hqv8AKscRhuX3obHflmbe0tSrv3uj7/8AB/P8+RopcUlcJ9GFFFFIYlFFFABRRRQAUlLSUAFFFFAwooooAKKKKQBRRXY+Ffh1e+I9POoTXaafasdsLSRM5mI6kAdh6+tFwOOoyfWvTR8Gyf8AmYYf/AN/8aX/AIU0R/zMUP8A4Bv/AI0rhY8yyfWjJ9a9M/4U4f8AoYof/AN/8aP+FOE9PEUH/gI/+NFwseZ5PrRk+tem/wDCm2/6GKD/AMBH/wAaP+FNN/0MUH/gI/8AjRcLHmWSe9dV8NIppPH+krDIUxKzOR3QISwPsQMfjXSf8KacD/kYoP8AwEf/ABrqPCng2w8JebPDM95fSp5bXDpsCKeoRecZ7knNDaGkdOMqKd5mKg8w96PMAPNSM4/4t6n9n8IQWgOGvLwZHqsa5P6steMqS7bVGWPAHvXonxivkm1fTtODf8etqZHX0eQ5/PaFrjPDUCzeKNKjY/K95CDn03iqV7Ce59EWlkmmafZ6euMWdtHDx6hRn9c1JupLkt9rnz/z0b+dRF6kZJPdNaWlxdDJMEEkox6qhI/UV8yO5Y5J5PJr6WL+wYdCpGQQeCD7Yrz3UPhDY3F00unaq9pExJEM8Jk2D0DA5I+opp2E1c8por03/hTTY/5GKD/wEf8AxpP+FOn/AKGKD/wDf/GquKx5nRXpn/CnCeniKD/wEf8Axpf+FNN/0MUH/gI/+NFwseZhSelfQ/hPTJdF8IaXp8ylJkh82VT1V3O4g+4BFYPh34b6PoN2l7czPqlzEQ0Ykj8uFGHfbklj6Z49q7EzFySxySckmpbuNIkD+tTQOhmQOQFByx9AOT+gqnvzWV4o1MaN4T1S/wB+1/IMEPOCZJPlGPoMn8KQzwvW9ROq63fagx5uriSXr2LEj9MVL4Zs/wC0vE2m2hGVkuUDD/ZByf0BrL2/pXReBnW38UW90R/x7q7/AI4wP51prYjqe9CQsSxPU5pwbFUbe4WaJZEOVYZFWA9ZlmH8Rb/7H4A1JlOGuTHbL/wJst+imvAyea978X+G38V6TbWCailmsM7TPvhZ9524Xoe3P51yH/CmmP8AzMUP/gG/+NNOwmjzOivTf+FNEf8AMxQ/+Ab/APxVH/CnD/0MUP8A4Bv/APFVVxWPMqSvTf8AhTh/6GKH/wAA3/8AiqcPgyx/5mOD/wAA3/xo5gseY0V6BrXwrOjaLeanJr0EiWkW8r9mdSxzgAEnqSQK8/A7U07iasd58H7L7R4ya7K/LY2kkufRiNg/9CNey7scV578HLA2+hapqRHNzPHboSOyAscfiw/Ku9ZzUMpE28V5r8Zb/FjpOnKf9ZJJcuPYYRf/AGavQt2TXIeMfAT+KdVjvhrEVskdukKxNbs5GMknIOOSTSQzxSivSx8G5D/zMMH/AICP/jSn4NSD/mYYP/AR/wDGruiLHmdFel/8KcfP/IwQf+Aj/wCNOT4NsWG/xBDt77bR8/qaOZBY80jVnkVEUuzEAKoySewFfRnh3SzoPhnTdKcYlt4AZh6SMSzD8CcfhWR4a8BaH4YnW8j82+v0+5cXAAWI+qIOh9yTXR7u+alu5SVibfT4pEWVXkIWNPncnoFHJ/QVX34rC8ba2ui+DdQuN22a5Q2luM8lnHzEfRcmkM8M1S9fUtUu7+T71zM8p/4ExP8AWtXwLp/9peNtItmUMn2lZHB7qnzn9Frnwa9E+D1i0uuahqJB22doUU9t0hCj9A1W9iFueutKXJY9WOTSb6h30u6oLML4h3/2LwDqbBsPcBLZf+BNk/8AjqmvAj1r1f4xX+zSdJ04NzNLJcuPZQEX+bV5RVxJkd58IbE3HjB71h8lhayS5/2m+Rf/AEI/lXsYavPPg9ZmDQNU1Bl5ubhIFPsg3H9WFd9uqWNE26vPPjJqJi0TTNPBOZ7h52A9EAUfqxrvC1ch4y8DXHi3Ube6XVYLWOC3ESxPC7HO4knI45z+lIZ4ruJ70c16R/wpy5/6D1p/4DyUv/Cm7n/oPWn/AIDyVfMiLM82yaMn1r0j/hTlz/0HrT/wHkpP+FOXP/QetP8AwHko5kFjzjJ9aSvSf+FN3P8A0HrT/wAB5KB8Hbn/AKD1p/4DyUXQWPNqK3fFvhZ/Cmow2Ul7FdPLCJsxoyhQSQAc/SsMKSaYHqfwYs9sesakw7R2yHPqS7fyWvTt+a5H4b2X2DwFZMQA17NJct9M7F/Ra6ffWbLJs1yXir4g2fhrVv7MlsJrmRYUkZ45VUAsM4wR6YrqUJkZUU8uQo/GvAPHGo/2n411a6Ugoblo0I6FU+QfotNbiZ2N18WbKaNk/sa4IYYIadcH9K57wt4ui0LxUt1HFJDp1wfKuYi24hCeG6dVPI/Ed65GnA1Vibn1BnBxkMOoZTkEHoR7EUu6uG+GHib+19AbSbh83mmKPLJPMkHb/vk8fQiux8yoLJ9+CMk474rgPGHxLv8Aw1q0+lR6LH5seCk08xZJEP3WCqBwR7+1dxurlfiL4aXxD4fN1bR7tQ01TJGB1ki6unuR94fj60AeUa/4v1rxKw/tO9Z4lOUgQbIl+ijv7nJrFoIHakrQgKKKKACiiloABS0AU+OJ5ZFjjRndjhVUZJPoBTJbsNxXY+G/BpmCX2rIViPzR2x4Z/Qt6D26n2rQ8N+EYtP2Xmoqst2OUhPKwn1Pq36D3rpy2TknJPUmvQoYX7U/uPmcwzZu9PDv1f8Al/n93cUAKoVQAqjAAGAB6AdqM0maK9E+bHCnAEnAqGSWOGF5ppFjijGXdzgKPeuA8S+LpNTDWdgWis+jN0ab6+i+351jVrRprU6sJgquKnyw26vt/XY0vEnjMxlrLR5Mt0kul7eyf/Ffl60zw14NLFb7WEJz8yWzdT7v/h+fpXHQ3ElvMk0LFJI2DIw6gjoa9I8OeKYtbQW8+2K/UcqOBL7r7+orjpSjVqXqP0XQ97GUKmCw3Lhlp9p9f6/I3+mPQDAA7UZpuaK9I+VsOzRmmZozQFji/FPg8IH1DSY/l5aW2Ufd9WQenqO3auJNe2AkHIrkfFHg8XRfUNLjAnPzS269JP8AaX39u/avPxGG+1A+ly3NbWpV36P/AD/z+84CinMpBIIII7Gm4rzj6i4lFFFIYUlLRQAlFFFABRRRQAUUUUDCiitjwvpNjrGrpDqWqW+m2afNNNNIFJX+6merH9OtIDZ8BeCz4kuje36smlWzYkIODO/Xy1P8z2Hua9j2qqqiIsccahERBhUUdFA7AVkQaz4Xs7aG0stb0mC1gXZFEt0MKP6k9Se5qUeJNA7+INK/8ChUsZp7qN1Zh8R+H/8AoYNL/wDAoUn/AAkfh/8A6GHS/wDwKFIZp5zRWaPEnh7/AKGHS/8AwKFO/wCEj8P/APQw6V/4FrQBpA0bqzD4j8P/APQw6V/4FrSf8JH4fP8AzMOlf+BS0Aam7ikzWZ/wkfh//oYNK/8AAtaZN4p8NQqWk8RacAOuyUyH8lBoA185qpq2qWOg6XJqmoN+5j4SMHDTv2Rf6nsK5LVfinodkjLpcE+pzdmkUwwj/wBmb9K8013xFqniO9+1alcGRlG2NFG1Il9FUcAU0hXINX1O61rVrnUrxg09zIXcjoPQD2AwB9KgtbiS1uYriI4kidXQ+4OR+oqLNLV2EfSVtq1vrWn2+r2hBgvE39fuP/Eh9wc07dmvDPCnjPUfC0zrCFubKYgzWkpO1j/eB6q3uPxzXp2nfEPwrqCKWv30+U9YryM4B9nUEH8cVDRVzpQaXNZn/CSeHyMjxBpZB/6e1H86afEWgn/mP6X/AOBiUgNTfSbqzB4g0I/8x/Sv/AxKcNd0L/oP6T/4GJQBog07fWadd0Ptr+lf+BqU3/hIND/6D2lf+Bif40Aae+jOayZPEWgxLufxBpYH+zchj+S5NZWofEfwvp6nybqfUpQOEtoiiE+7vj9AaAOuCbgzF0jRFLO7nCoo6knsK8a+IfjBPEV/HZaezf2XZE+UTwZnPWQj9B7fWqvijx9qviZDakJZ6eDkWsJOGPYu3Vz9ePauXJzVJEtgK6LwwnlrLOf4mCD8OTXPCt7T7mC2solNxEGOWYbxwTVEnqXhvUBJEbdm5HK10SvXk2n67b2tzG/22FRnn5xXoFt4j0Mxoz69pikgEg3S5FQy0beaXdisv/hJPD//AEMGl/8AgWtH/CR6B/0MGl/+Ba0hmmXzSbqzf+Ei0D/oYNK/8C1o/wCEi8P/APQwaV/4FrQBpZFODYrKPiLQe3iDSv8AwLWnJ4j0DofEGlf+Ba0AYHxU1PyPCcdkvDXt0ob3VBuP6lfyrx3BzxXdfFPWLLUtUsILC8gu4ba3JaSBw673bkZHoAtcNGN8ixlgu4hcscAZ71a2Je57x4Gtzp3gXSYSMPMj3L++9jj/AMdArd3ZrNbXvDUSRQ2/iHSvKgiSJP8AS1HCqB/SmjxH4f7+INK/8C1qCjTzRnNZh8R+H/8AoYNK/wDAtaB4j0D/AKGDSv8AwLWgDSzS7qzP+Ej8P/8AQwaV/wCBa0v/AAkWgf8AQwaV/wCBi0AaXWnZwKy/+Ei0Af8AMwaV/wCBi0n/AAkeg/8AQwaV/wCBi0Aahajk1jyeKvDUAzL4i04AddkpkP5KDWJqXxW8P2SEafBc6nL2JXyIvxJyx/IUAdjLNBb20t1dzpb20C7pZpDhUH9T6Dqa8S8deLD4p1ZTArRadagpaxN1wert/tN+gwKqeJPGGr+KJV+3TKlvGcxWsI2xR++O59zk1hGrSJbDpXsfwotvsng+5vCuGvrzAPqka4/mxrxxevNe6eGtU0DT/COkWB17Skkhtt0qtdIpEjncwPuM4/ClIEdDvzS5yM1mHX9Bzx4g0r/wMSli8Q6AJk8zxBpQTcN2Lxemeako8z+LN35/jI2gPy2FtFBjP8RG9v1b9K4joa0fEWpf2r4j1G/DBhcXUjgjpgscfpiqCJ5hC5ALcAk4Aq1sQ9z3XwNb/YPAukwkYeZHuX+rscfoBW9msxNZ8N20EFtD4h0ny7eGOFP9LQcKoH9KP+Eh0L/oYNK/8DEqCzSzS7sVmjxDoP8A0MGlf+BiUf8ACQ6B/wBDBpX/AIGJQBpbqXdWX/wkWgf9DBpX/gWtL/wkWgf9DBpP/gYtAGluo3Vm/wDCQ6D/ANDBpX/gYlJ/wkOg/wDQwaV/4GJQBp7qAGdgqjljgVlnxFoQ/wCY/pX/AIGJUlt4p8P28qzya9pjLFlyq3aknAzgD1oA8h+I199v8damyHMcEgt057RgL/MGuYXcW2qCWPAA9akurp7u6luJDl5pGkb6kkn+daXhWGzn8UaauoTxQWguUeaSZgqhVO45J9cY/Gr6EdT3y2gXT9PstNUYFnaxQ/iFGf1JpxNULjxDoUk8ko8Q6Sd7lv8Aj8TuajHiHQx/zH9K/wDAxKgs0ZbpbC1uL9zhbSCSc/8AAVJH64r5ukkaSRnc5diWY+pPJr2bxr4m0oeCtTgs9Wsri4uVjhWOC4V22lwWOB2wP1rxcnPNVElhRSUVQjT8Oa5ceHNdtdUtvmaBvnQniRDwyn6ivoSGa3u7aG8tJPMtrmMSwt6qf6jofpXzTXp/wx8XWkOl3Ghatew2qQnzrOWeQIoyfnjyf++h+NS0NM9HLYpBM0brIhwynIrMPiDQ/wDoPaV/4GJ/jSjXtC6nXtK/8DE/xqSjyr4jeGRoWuC7tI9un6hmWADpG2fnj/Anj2Irka9z8RTeGfEXh+40u48QaSrt+9tpftaHypQOD9D0Psa8NkQxyMhxlSQcEEfn3q0SxtFFLTEFKBRWjo+i3etXPk2y4Rf9ZK33Ix7+/t1NVGLbsjOpUjTi5SdkivY2NzqN0lraRGWV+ij+ZPYe9ei6D4ct9DTeSs96ww02OE9k9B79T7Vb0nSbTRrXyLRSS3+tmb70h9/Qegq4TXq0MMoe9Lc+Qx+ZyxHuU9I/i/8AgeX3jhRTc0oNdZ5Fhagvb61061a6vJRHEvHqWPoo7mq2s6zaaJbCW5O6Rx+6hU/M/wDgPevNtV1e71e6NxdyZxwiLwsY9AK5q+IVPRbnp4DLp4p80tI9+/p/mXNf8R3WuS7TmG0Q5jgB/Vj3P8u1YxNITSZryZScndn2NKjClBQgrJC96dHI0bq6MUdTlWU4IPqDTM0ZqbmrVz0jwv4pXVwtlesqXwHyt0E/+De3euiJxXi6sVIZSQQcgg4Irv8Awx4tXUAlhqThbvpFOeBN7N6N79/rXp4fE392Z8nmWV+zvVorTqu3p5fl6bdTmkzSHIOCORRmu48Gw4GnZqPNLmgVjnPE/hVdU3XtgoS96vH0E/8Ag38688kRo3ZHUq6khlYYIPoRXs4NYXiXwzDrUZuYNsd+o4Y8CUeje/ofzrhxGG5vehue9luaOlalWfu9H2/4H5em3mVFSTwyW8zwzRtHIh2sjDBBqM15jR9ammroSiiikMSilpKACiiigAooooGFHIoooAXJ9TRuPqaSigBdx9TRuPqaSigBdx9TRk+ppKKAFyfWjcfU0lFAC5PrRk+ppKKBBRRRQAUUUUALRmkooAXJ9aM0lFADs0maSloAM0ZopKAFyaKKKACiiigAFFFFACg4oyc9aSigBcmjJpKKAFyaM0lFAC5NFJRQAvNJS0UALk460maKKADNGTRRQAZooooAKM0UUCFyfWkoopgFFFFIAooopgLmikooAMUuaSigBaKSigBc0ZpKKQC0ZpKKAFopKKACiiigBMUtFFAwzRmiimAUUUUgEooooAKKKWgAopKWgApKWigAFSwQS3MwigieWQ9FRSxP4CpbS5gtzmSxhuTn/lqzY/IEVuQeN7y0i8q107T7dP7sUTLn64PNaQjF/EzlrVK0dKcL+rSLOk+BLmYrLqj/AGePr5SEGQ/Xsv6muzt7W3s7ZLa1hWGFPuovr6n1Pua4YePtUH/LtZ/98N/8VSnx9qh/5d7If9s2/wDiq7qdWhT+E8DE4PMcS/3lrdr6HeUVwP8Awnmrf88bIf8AbJv/AIqmnx1q/wDcsx/2x/8Ar1r9bpnL/Y+K8vvO/bisbXvEtvokZiQLNesPliJ4j93/AMO9cw/jnWWUqDbISMBlgGR7jnrXOu7O7O7FnY5ZmOST6msquLVrQOzC5NLnvX2XRdSW7vLi+uXubqVpZZDlmb/PA9qgzSGivObufSxioqy2CkoopFBRRRQAopQabSimI7vwx4sFwI9O1SUCX7sNy54b0Vz6+h/OusKsrFWGCOoNeNA10Vn421a0tI7Yi3uBENqvMhLY7AkEZxXfRxVlaZ85jsocpc9Druv8v8j0OiuC/wCE91T/AJ9rL/v23/xVL/wn2p/8+tkf+AN/8VXR9bpnnf2Piuy+873NL1rgh4/1EdbOz/J/8ad/wsG//wCfG0/8f/xo+tUxf2Ri+y+9HR+IPDNvrkHmKyw3iDCSkcMP7re3oe1ec6jpl5pdx5F5A0T9ieje4PQ10f8AwsG//wCfG0/N/wDGo7jx5dXUBguNLsJoj1SQMw/nXLWlRqap2Z6uBp5hhlySjzR9Vp6f5HKGirF3PBPJvhtEth3VHZh+G7OKr1xM9+LbV2rBSUUUigooooAKKKKBhRRRQAUUUUAFFFFABS0UUCEooooGFFFFAgooooAWkoooAKKKKACiiigBaKKKACkoooAXvRRRQAUUUUAFHaiigAo70UUAFLRRQAlLRRTASloopAFFFFAg7UUUUAFFFFMAooopAHeiiimAUUUUgCiiimAUUUUAFFFFABRRRQAUUUUAFFFFABRRRQAUUUUgCiiimAUUUUAFFFFIYUlFFABRRRQAUtFFABSUUUwFpKKKQCiloopiCiiigAooooAKSiigAooooAKSiikMKKKKACgUUUAOFGaKKZIuaM0UUAGaTNFFACUUUUDEoNFFIYlFFFABRRRQMKKKKAP/2Q==" alt=""></div>

<header class="topbar">
  <div class="brand">
    <img class="brand-logo" src="data:image/jpeg;base64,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" alt="Soldier-X">
    <div>
      <div class="brand-name">SOLDIER <span>X</span></div>
      <div class="brand-sub">Threat Intelligence Report &middot; MITRE ATT&amp;CK</div>
    </div>
  </div>
  <div class="meta">
    <span class="pill">Window <b id="metaWindow"></b></span>
    <span class="pill">Generated <b id="metaGen"></b></span>
    <button class="icon-btn" id="themeBtn" title="Toggle light / dark"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M12 3a9 9 0 0 0 0 18z" fill="currentColor"/></svg></button>
  </div>
</header>

<main class="wrap">
  <section class="kpis" id="kpis"></section>

  <section class="scope">
    <div class="scope-label">Scope</div>
    <div class="chips" id="scopeChips"></div>
  </section>

  <section class="toolbar">
    <div class="search"><input id="q" type="search" placeholder="Search titles, summaries, sources, CVE IDs, techniques...  (press / to focus)" autocomplete="off"></div>
    <select id="dateSel" title="Published">
      <option value="all">Any date</option>
      <option value="1">Last 24 hours</option>
      <option value="3">Last 3 days</option>
      <option value="7">Last 7 days</option>
      <option value="14">Last 14 days</option>
      <option value="30">Last 30 days</option>
      <option value="90">Last 90 days</option>
      <option value="365">Last year</option>
    </select>
    <select id="statusSel" title="Status">
      <option value="all">All articles</option>
      <option value="new">New this run</option>
      <option value="old">From previous report</option>
    </select>
    <select id="sortSel" title="Sort">
      <option value="new">Newest first</option>
      <option value="old">Oldest first</option>
      <option value="src">Source A-Z</option>
      <option value="mitre">Most techniques</option>
    </select>
    <button class="btn btn-mitre" id="btnMitre">&#9876; MITRE ATT&amp;CK</button>
    <button class="btn btn-vuln" id="btnVuln">&#9888; Vulnerabilities</button>
    <button class="btn btn-ghost" id="btnFeeds">Feed health</button>
    <button class="btn btn-ghost" id="btnExport">Export CSV</button>
  </section>
  <div class="active-filters" id="activeFilters"></div>

  <section class="charts" id="charts">
    <div class="card chart-card"><div class="card-title">Articles per day</div><div class="chart-box"><canvas id="cTimeline"></canvas></div></div>
    <div class="card chart-card"><div class="card-title">Top keywords</div><div class="chart-box"><canvas id="cKeywords"></canvas></div></div>
  </section>

  <section class="card list-card">
    <div class="list-head"><div class="card-title" id="listTitle">Articles</div><div class="muted small" id="listCount"></div></div>
    <div class="table-wrap">
      <table class="grid">
        <thead><tr><th style="width:118px">Published</th><th style="width:160px">Source</th><th>Article</th><th style="width:220px">MITRE ATT&amp;CK</th><th style="width:96px">Analyze</th></tr></thead>
        <tbody id="rows"></tbody>
      </table>
    </div>
    <div class="empty" id="empty" hidden>No articles match the current scope and filters.</div>
    <div class="more" id="moreBox"><button class="btn btn-ghost" id="btnMore">Show more</button></div>
  </section>

  <div class="foot">Soldier-X &middot; keyword-based tagging &mdash; always verify MITRE mappings and CVE details against the original article.</div>
</main>

<!-- MITRE -->
<div class="modal" id="mMitre">
  <div class="mbox">
    <div class="mhead h-mitre"><h2>&#9876; MITRE ATT&amp;CK coverage <span class="small" id="mitreScope" style="opacity:.85;font-weight:500"></span></h2><button class="x" data-close>&times;</button></div>
    <div class="mbody">
      <div class="tactics" id="tactics"></div>
      <input class="msearch" id="mitreQ" placeholder="Search technique ID or name (e.g. T1566, phishing, lsass)...">
      <div id="mitreBody"></div>
    </div>
  </div>
</div>

<!-- Vulnerabilities -->
<div class="modal" id="mVuln">
  <div class="mbox">
    <div class="mhead h-vuln"><h2>&#9888; Vulnerabilities</h2><button class="x" data-close>&times;</button></div>
    <div class="mbody">
      <div class="tabs">
        <button class="tab" data-tab="kev">CISA KEV (new)</button>
        <button class="tab" data-tab="art">CVEs in articles</button>
        <button class="tab" data-tab="nvd">NVD published</button>
      </div>
      <div id="tab-kev" class="tabpane"></div>
      <div id="tab-art" class="tabpane"></div>
      <div id="tab-nvd" class="tabpane"></div>
    </div>
  </div>
</div>

<!-- Feeds -->
<div class="modal" id="mFeeds">
  <div class="mbox">
    <div class="mhead h-feeds"><h2>Feed health</h2><button class="x" data-close>&times;</button></div>
    <div class="mbody" id="feedsBody"></div>
  </div>
</div>

<div class="toast" id="toast"></div>

<script>const SX = __SX_DATA__;</script>
<script>
(function () {
'use strict';

/* ---------- data ---------- */
const arr = v => Array.isArray(v) ? v : (v == null ? [] : (Array.isArray(v.value) ? v.value : [v]));
const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const safeUrl = u => /^https?:\/\//i.test(u || '') ? u : '#';
const $ = id => document.getElementById(id);

const CATS = arr(SX.cats);
const catById = {}; CATS.forEach(c => catById[c.id] = c);
const MITRE = SX.mitre || {};
const TACTICS = arr(SX.tactics);
const kevSet = new Set(arr(SX.kevIds));
const KEV = arr(SX.kev);
const FEEDS = arr(SX.feeds);
const mName = id => (MITRE[id] && MITRE[id].n) || id;
const mTactic = id => (MITRE[id] && MITRE[id].t) || 'Other';
const attackUrl = id => 'https://attack.mitre.org/techniques/' + id.replace('.', '/') + '/';

const ITEMS = arr(SX.items).map((x, i) => {
  const o = Object.assign({}, x, { i: i, k: arr(x.k), c: arr(x.c), m: arr(x.m), cve: arr(x.cve) });
  o.h = [o.t, o.s, o.src, o.k.join(' '), o.m.join(' '), o.m.map(mName).join(' '), o.cve.join(' ')].join(' ').toLowerCase();
  return o;
});

/* ---------- state ---------- */
const state = { scope: 'all', q: '', days: 'all', status: 'all', sort: 'new', tech: null, cve: null, limit: 100 };
let current = [];

function readHash() {
  const p = new URLSearchParams(location.hash.slice(1));
  if (p.get('scope') && (p.get('scope') === 'all' || catById[p.get('scope')])) state.scope = p.get('scope');
  if (p.get('q')) state.q = p.get('q');
  if (p.get('tech')) state.tech = p.get('tech');
  if (p.get('cve')) state.cve = p.get('cve');
}
function writeHash() {
  const p = new URLSearchParams();
  if (state.scope !== 'all') p.set('scope', state.scope);
  if (state.q) p.set('q', state.q);
  if (state.tech) p.set('tech', state.tech);
  if (state.cve) p.set('cve', state.cve);
  const h = p.toString();
  try { history.replaceState(null, '', h ? '#' + h : location.pathname + location.search); } catch (e) {}
}

function passes(x, ignoreScope) {
  if (!ignoreScope && state.scope !== 'all' && !x.c.includes(state.scope)) return false;
  if (state.days !== 'all' && x.ts < Date.now() / 1000 - (+state.days) * 86400) return false;
  if (state.status === 'new' && !x.n) return false;
  if (state.status === 'old' && x.n) return false;
  if (state.tech && !x.m.some(id => id === state.tech || id.indexOf(state.tech + '.') === 0)) return false;
  if (state.cve && !x.cve.includes(state.cve)) return false;
  if (state.q) {
    const terms = state.q.toLowerCase().split(/\s+/).filter(Boolean);
    for (const t of terms) if (!x.h.includes(t)) return false;
  }
  return true;
}

/* ---------- render ---------- */
function render(keepLimit) {
  if (!keepLimit) state.limit = 100;
  const pre = ITEMS.filter(x => passes(x, true));
  let list = state.scope === 'all' ? pre : pre.filter(x => x.c.includes(state.scope));
  const s = state.sort;
  list = list.slice().sort((a, b) =>
    s === 'old' ? a.ts - b.ts :
    s === 'src' ? (a.src.localeCompare(b.src) || b.ts - a.ts) :
    s === 'mitre' ? (b.m.length - a.m.length || b.ts - a.ts) : b.ts - a.ts);
  current = list;
  renderChips(pre);
  renderKpis(list);
  renderActive();
  renderRows(list);
  renderCharts(list);
  writeHash();
}

function renderChips(pre) {
  const counts = {}; pre.forEach(x => x.c.forEach(c => counts[c] = (counts[c] || 0) + 1));
  let h = '<button class="chip' + (state.scope === 'all' ? ' on' : '') + '" data-scope="all" style="--c:var(--accent)"><span class="dot"></span>All<span class="cnt">' + pre.length + '</span></button>';
  CATS.forEach(c => {
    const n = counts[c.id] || 0;
    h += '<button class="chip' + (state.scope === c.id ? ' on' : '') + (n ? '' : ' zero') + '" data-scope="' + esc(c.id) + '" style="--c:' + esc(c.color) + '"><span class="dot"></span>' + esc(c.name) + '<span class="cnt">' + n + '</span></button>';
  });
  $('scopeChips').innerHTML = h;
}

function renderKpis(list) {
  const cves = new Set(); const techs = new Set(); let kevArt = 0; let newC = 0;
  list.forEach(x => { x.cve.forEach(c => cves.add(c)); x.m.forEach(m => techs.add(m)); if (x.cve.some(c => kevSet.has(c))) kevArt++; if (x.n) newC++; });
  const ok = FEEDS.filter(f => f.status === 'OK').length;
  const k = (lbl, val, sub, color, action) =>
    '<' + (action ? 'button' : 'div') + ' class="kpi' + (action ? ' click' : '') + '"' + (action ? ' data-act="' + action + '"' : '') + ' style="--k:' + color + '"><div class="lbl">' + lbl + '</div><div class="val">' + val + '</div><div class="sub">' + sub + '</div></' + (action ? 'button' : 'div') + '>';
  $('kpis').innerHTML =
    k('Articles in view', list.length, 'of ' + ITEMS.length + ' collected', 'var(--accent)', '') +
    k('New this run', SX.trackNew ? newC : '&ndash;', SX.trackNew ? 'not in previous report' : 'no previous CSV loaded', 'var(--new)', '') +
    k('CVEs mentioned', cves.size, kevArt + ' article(s) cite a KEV CVE', '#ef4444', 'art') +
    k('KEV added', KEV.length, 'CISA, last ' + SX.days + ' day(s)', '#f97316', 'kev') +
    k('ATT&amp;CK techniques', techs.size, 'detected in view', 'var(--mitre)', 'mitre') +
    k('Feeds online', ok + '/' + FEEDS.length, (FEEDS.length - ok) ? (FEEDS.length - ok) + ' with problems' : 'all healthy', ok === FEEDS.length ? '#22c55e' : '#eab308', 'feeds');
  const cat = catById[state.scope];
  $('listTitle').textContent = cat ? cat.name : 'All articles';
  $('listCount').textContent = list.length + ' article' + (list.length === 1 ? '' : 's');
}

function renderActive() {
  const f = [];
  if (state.tech) f.push(['tech', 'Technique: ' + state.tech + ' ' + mName(state.tech)]);
  if (state.cve) f.push(['cve', 'CVE: ' + state.cve]);
  if (state.q) f.push(['q', 'Search: "' + state.q + '"']);
  $('activeFilters').innerHTML = f.map(a => '<span class="af">' + esc(a[1]) + '<button data-clear="' + a[0] + '" title="Remove">&times;</button></span>').join('');
}

function rowHtml(x) {
  const cats = x.c.map(id => { const c = catById[id]; return c ? '<span class="tag" style="--c:' + esc(c.color) + '" data-scope="' + esc(id) + '">' + esc(c.name) + '</span>' : ''; }).join('');
  const cves = x.cve.slice(0, 6).map(id => {
    const kv = kevSet.has(id);
    return '<a class="cve' + (kv ? ' kev' : '') + '" href="https://nvd.nist.gov/vuln/detail/' + esc(id) + '" target="_blank" rel="noopener" title="' + (kv ? 'Listed in CISA KEV (known exploited)' : 'Open in NVD') + '">' + esc(id) + (kv ? ' &middot; KEV' : '') + '</a>';
  }).join('') + (x.cve.length > 6 ? '<span class="muted small">+' + (x.cve.length - 6) + ' more</span>' : '');
  const m = x.m.slice(0, 6).map(id => '<button class="mb" data-tech="' + esc(id) + '" title="' + esc(mName(id) + ' (' + mTactic(id) + ')') + '">' + esc(id) + '</button>').join('') +
    (x.m.length > 6 ? '<span class="muted small">+' + (x.m.length - 6) + '</span>' : '');
  return '<tr class="' + (x.n ? 'is-new' : '') + '">' +
    '<td class="c-date">' + esc(x.d.slice(0, 10)) + '<div class="muted small">' + esc(x.d.slice(11)) + '</div></td>' +
    '<td><span class="src" title="' + esc(x.src) + '">' + esc(x.src) + '</span></td>' +
    '<td><a class="ttl" href="' + esc(safeUrl(x.u)) + '" target="_blank" rel="noopener">' + esc(x.t) + '</a>' + (x.n ? '<span class="new">NEW</span>' : '') +
      (x.s ? '<div class="sum">' + esc(x.s) + '</div>' : '') +
      ((cats || cves) ? '<div class="tags">' + cats + cves + '</div>' : '') +
      (x.k.length ? '<div class="kw">' + x.k.map(esc).join(' &middot; ') + '</div>' : '') + '</td>' +
    '<td>' + (m || '<span class="muted small">&ndash;</span>') + '</td>' +
    '<td><div class="ai"><button class="ai-b gpt" data-ai="gpt" data-i="' + x.i + '">ChatGPT</button><button class="ai-b cl" data-ai="claude" data-i="' + x.i + '">Claude</button><button class="ai-b gem" data-ai="gemini" data-i="' + x.i + '">Gemini</button></div></td></tr>';
}

function renderRows(list) {
  const shown = list.slice(0, state.limit);
  $('rows').innerHTML = shown.map(rowHtml).join('');
  $('empty').hidden = list.length > 0;
  const rest = list.length - shown.length;
  $('moreBox').style.display = rest > 0 ? '' : 'none';
  $('btnMore').textContent = 'Show ' + Math.min(rest, 100) + ' more (' + rest + ' remaining)';
}

/* ---------- charts ---------- */
let chT = null, chK = null;
const cssVar = v => getComputedStyle(document.documentElement).getPropertyValue(v).trim();
function renderCharts(list) {
  if (typeof Chart === 'undefined') { $('charts').style.display = 'none'; return; }
  const muted = cssVar('--muted'), border = cssVar('--border'), accent = cssVar('--accent');
  Chart.defaults.color = muted; Chart.defaults.borderColor = border;
  Chart.defaults.font.family = '"Segoe UI",system-ui,sans-serif';

  const byDay = {}; list.forEach(x => { const d = x.d.slice(0, 10); byDay[d] = (byDay[d] || 0) + 1; });
  const keys = Object.keys(byDay).sort();
  const labels = [], data = [];
  if (keys.length) {
    const start = new Date(keys[0] + 'T00:00:00'), end = new Date(keys[keys.length - 1] + 'T00:00:00');
    const spanDays = Math.round((end - start) / 86400000);
    if (spanDays <= 120) {
      for (let d = new Date(start); d <= end; d.setDate(d.getDate() + 1)) {
        const k = d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0');
        labels.push(k.slice(5)); data.push(byDay[k] || 0);
      }
    } else { keys.forEach(k => { labels.push(k); data.push(byDay[k]); }); }
  }
  if (chT) chT.destroy();
  chT = new Chart($('cTimeline'), {
    type: 'bar',
    data: { labels: labels, datasets: [{ data: data, backgroundColor: accent, borderRadius: 4, maxBarThickness: 26 }] },
    options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } },
      scales: { x: { grid: { display: false } }, y: { beginAtZero: true, ticks: { precision: 0 } } } }
  });

  const kc = {}; list.forEach(x => x.k.forEach(k => kc[k] = (kc[k] || 0) + 1));
  const top = Object.entries(kc).sort((a, b) => b[1] - a[1]).slice(0, 8);
  const palette = ['#22d3ee', '#ff4d6a', '#a855f7', '#ff9f43', '#3b82f6', '#22c55e', '#eab308', '#ec4899'];
  if (chK) chK.destroy();
  chK = new Chart($('cKeywords'), {
    type: 'bar',
    data: { labels: top.map(t => t[0]), datasets: [{ data: top.map(t => t[1]), backgroundColor: top.map((t, i) => palette[i % palette.length]), borderRadius: 4 }] },
    options: { indexAxis: 'y', responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } },
      onClick: (e, els) => { if (els.length) { state.q = top[els[0].index][0]; $('q').value = state.q; render(); } },
      scales: { x: { beginAtZero: true, ticks: { precision: 0 } }, y: { grid: { display: false } } } }
  });
}

/* ---------- AI ---------- */
function prompt(x) {
  return 'Please analyze this cybersecurity article "' + x.t + '" and provide a professional, well-structured, technically accurate summary. Include: 1. Executive Summary 2. Key Technical Details 3. Threat Actor/Campaign Information (if applicable) 4. Impact and Risk Assessment 5. MITRE ATT&CK Techniques (if detected) 6. Recommended Mitigations with examples 7. IOCs mentioned (if any). Article URL: ' + x.u;
}
function toast(msg) { const t = $('toast'); t.textContent = msg; t.classList.add('show'); clearTimeout(toast._t); toast._t = setTimeout(() => t.classList.remove('show'), 2600); }
function openAI(kind, x) {
  const p = prompt(x);
  if (kind === 'gpt') window.open('https://chatgpt.com/?q=' + encodeURIComponent(p), '_blank', 'noopener');
  else if (kind === 'claude') window.open('https://claude.ai/new?q=' + encodeURIComponent(p), '_blank', 'noopener');
  else {
    const go = () => window.open('https://gemini.google.com/app', '_blank', 'noopener');
    if (navigator.clipboard) navigator.clipboard.writeText(p).then(() => { toast('Prompt copied - paste it into Gemini (Ctrl+V)'); go(); }, () => { toast('Could not copy the prompt'); go(); });
    else go();
  }
}

/* ---------- modals ---------- */
function openModal(id) { $(id).classList.add('open'); document.body.style.overflow = 'hidden'; }
function closeModals() { document.querySelectorAll('.modal.open').forEach(m => m.classList.remove('open')); document.body.style.overflow = ''; }

/* MITRE */
let mitreTactic = null;
function openMitre() {
  mitreTactic = null; $('mitreQ').value = '';
  const cat = catById[state.scope];
  $('mitreScope').textContent = '- ' + current.length + ' article(s)' + (cat ? ' in ' + cat.name : '');
  renderMitre(); openModal('mMitre');
}
function renderMitre() {
  const map = {};
  current.forEach(x => x.m.forEach(id => (map[id] = map[id] || []).push(x)));
  const perTac = {};
  Object.keys(map).forEach(id => { const t = mTactic(id); perTac[t] = perTac[t] || new Set(); map[id].forEach(x => perTac[t].add(x.i)); });
  const max = Math.max(1, ...TACTICS.map(t => perTac[t] ? perTac[t].size : 0));
  $('tactics').innerHTML = TACTICS.map(t => {
    const n = perTac[t] ? perTac[t].size : 0;
    return '<button class="tac' + (mitreTactic === t ? ' on' : '') + (n ? '' : ' zero') + '" data-tac="' + esc(t) + '" style="--h:' + (n / max).toFixed(2) + '"><div class="tn">' + esc(t) + '</div><div class="tc">' + n + '</div></button>';
  }).join('');

  const q = $('mitreQ').value.trim().toLowerCase();
  let html = '';
  TACTICS.concat(['Other']).forEach(t => {
    if (mitreTactic && mitreTactic !== t) return;
    const ids = Object.keys(map).filter(id => mTactic(id) === t && (!q || (id + ' ' + mName(id)).toLowerCase().includes(q)))
      .sort((a, b) => map[b].length - map[a].length);
    if (!ids.length) return;
    html += '<div class="tgroup"><h3>' + esc(t) + '</h3>';
    ids.forEach(id => {
      const arts = map[id];
      const li = a => '<li><a href="' + esc(safeUrl(a.u)) + '" target="_blank" rel="noopener">' + esc(a.t) + '</a> <span class="muted small">' + esc(a.src) + ' &middot; ' + esc(a.d.slice(0, 10)) + '</span></li>';
      html += '<div class="tech"><div class="tech-h"><div><a class="tech-id" href="' + attackUrl(id) + '" target="_blank" rel="noopener">' + esc(id) + '</a> <span class="tech-n">' + esc(mName(id)) + '</span></div>' +
        '<div style="display:flex;gap:10px;align-items:center"><button class="link-btn" data-filter-tech="' + esc(id) + '">Show in table</button><span class="tech-c">' + arts.length + ' article' + (arts.length > 1 ? 's' : '') + '</span></div></div>' +
        '<ul>' + arts.slice(0, 5).map(li).join('') + '</ul>' +
        (arts.length > 5 ? '<ul hidden>' + arts.slice(5).map(li).join('') + '</ul><button class="link-btn" data-more style="margin:6px 0 0 18px">Show ' + (arts.length - 5) + ' more</button>' : '') +
        '</div>';
    });
    html += '</div>';
  });
  $('mitreBody').innerHTML = html || '<div class="loading">No ATT&amp;CK techniques detected for the current view.</div>';
}

/* Vulnerabilities */
const nvd = { loaded: false, loading: false, data: [], sev: 'ALL', q: '', err: '' };
function openVuln(tab) { openModal('mVuln'); showTab(tab || 'kev'); }
function showTab(tab) {
  document.querySelectorAll('.tab').forEach(b => b.classList.toggle('on', b.dataset.tab === tab));
  ['kev', 'art', 'nvd'].forEach(t => $('tab-' + t).style.display = t === tab ? '' : 'none');
  if (tab === 'kev') renderKev();
  if (tab === 'art') renderArtCves();
  if (tab === 'nvd') { renderNvd(); loadNvd(); }
}
const artCount = id => ITEMS.filter(x => x.cve.includes(id)).length;
function renderKev() {
  const q = ($('kevQ') && $('kevQ').value || '').toLowerCase();
  const rows = KEV.slice().sort((a, b) => (b.added || '').localeCompare(a.added || ''))
    .filter(v => !q || [v.id, v.vendor, v.product, v.name, v.desc].join(' ').toLowerCase().includes(q));
  const keep = $('kevQ') ? $('kevQ').value : '';
  $('tab-kev').innerHTML =
    '<div class="note">Vulnerabilities CISA added to the Known Exploited Vulnerabilities catalog in the last ' + SX.days + ' day(s). These are confirmed exploited in the wild &mdash; patch first.</div>' +
    '<input class="msearch" id="kevQ" placeholder="Filter by CVE, vendor, product...">' +
    (rows.length ? '<div class="table-wrap"><table class="vt"><thead><tr><th>CVE</th><th>Vendor / Product</th><th>Vulnerability</th><th>Added</th><th>Due</th><th>Ransomware</th><th>Articles</th></tr></thead><tbody>' +
      rows.map(v => { const n = artCount(v.id); return '<tr><td><a href="https://nvd.nist.gov/vuln/detail/' + esc(v.id) + '" target="_blank" rel="noopener"><b>' + esc(v.id) + '</b></a></td><td>' + esc(v.vendor) + '<div class="muted small">' + esc(v.product) + '</div></td><td>' + esc(v.name) + '<div class="muted small">' + esc(v.desc) + '</div></td><td style="white-space:nowrap">' + esc(v.added) + '</td><td style="white-space:nowrap">' + esc(v.due) + '</td><td>' + (v.ransomware === 'Known' ? '<span class="badge b-bad">Known</span>' : '<span class="muted small">' + esc(v.ransomware || '-') + '</span>') + '</td><td>' + (n ? '<button class="link-btn" data-filter-cve="' + esc(v.id) + '">' + n + ' article' + (n > 1 ? 's' : '') + '</button>' : '<span class="muted small">0</span>') + '</td></tr>'; }).join('') +
      '</tbody></table></div>' : '<div class="loading">' + (KEV.length ? 'No match.' : 'No KEV additions in this window (or the KEV catalog could not be downloaded).') + '</div>');
  const inp = $('kevQ'); inp.value = keep; inp.oninput = renderKev; if (keep) { inp.focus(); inp.setSelectionRange(keep.length, keep.length); }
}
function renderArtCves() {
  const map = {};
  current.forEach(x => x.cve.forEach(c => (map[c] = map[c] || []).push(x)));
  const ids = Object.keys(map).sort((a, b) => (kevSet.has(b) - kevSet.has(a)) || (map[b].length - map[a].length) || b.localeCompare(a));
  $('tab-art').innerHTML = '<div class="note">CVE IDs mentioned in the articles currently in view (scope and filters applied). KEV = confirmed exploited in the wild.</div>' +
    (ids.length ? '<div class="table-wrap"><table class="vt"><thead><tr><th>CVE</th><th>Status</th><th>Mentioned in</th><th></th></tr></thead><tbody>' +
    ids.map(id => '<tr><td><a href="https://nvd.nist.gov/vuln/detail/' + esc(id) + '" target="_blank" rel="noopener"><b>' + esc(id) + '</b></a></td><td>' + (kevSet.has(id) ? '<span class="badge b-kev">CISA KEV</span>' : '<span class="muted small">-</span>') + '</td><td>' +
      map[id].slice(0, 3).map(a => '<div><a href="' + esc(safeUrl(a.u)) + '" target="_blank" rel="noopener">' + esc(a.t) + '</a> <span class="muted small">' + esc(a.src) + '</span></div>').join('') + (map[id].length > 3 ? '<div class="muted small">+' + (map[id].length - 3) + ' more</div>' : '') +
      '</td><td><button class="link-btn" data-filter-cve="' + esc(id) + '">Filter</button></td></tr>').join('') +
    '</tbody></table></div>' : '<div class="loading">No CVE IDs found in the current view.</div>');
}
function parseCve(c) {
  const m = c.metrics || {}; let sev = 'UNKNOWN', score = 0;
  const pick = (list, lvl) => { if (list && list.length) { const d = list[0].cvssData || {}; sev = d.baseSeverity || list[0].baseSeverity || 'UNKNOWN'; score = d.baseScore || 0; return true; } return false; };
  pick(m.cvssMetricV40) || pick(m.cvssMetricV31) || pick(m.cvssMetricV30) || pick(m.cvssMetricV2);
  const d = (arr(c.descriptions).find(x => x.lang === 'en') || {}).value || '';
  return { id: c.id, pub: c.published || '', sev: String(sev).toUpperCase(), score: score, d: d };
}
async function loadNvd() {
  if (nvd.loaded || nvd.loading) return;
  nvd.loading = true; nvd.err = ''; renderNvd();
  try {
    const end = new Date(), start = new Date(Date.now() - SX.vulnDays * 86400000);
    const f = d => d.toISOString().slice(0, 10);
    const s = f(start) + 'T00:00:00.000', e = f(end) + 'T23:59:59.999';
    let idx = 0, total = 1;
    while (idx < total) {
      const r = await fetch('https://services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate=' + s + '&pubEndDate=' + e + '&resultsPerPage=2000&startIndex=' + idx);
      if (!r.ok) throw new Error('NVD responded ' + r.status);
      const j = await r.json();
      total = j.totalResults || 0;
      const v = arr(j.vulnerabilities);
      v.forEach(x => nvd.data.push(parseCve(x.cve)));
      idx += v.length;
      nvd.progress = idx + ' / ' + total; renderNvd();
      if (!v.length) break;
      if (idx < total) await new Promise(res => setTimeout(res, 6500));
    }
    nvd.loaded = true;
  } catch (err) { nvd.err = err.message || String(err); }
  nvd.loading = false; renderNvd();
}
function renderNvd() {
  const pane = $('tab-nvd');
  if (pane.style.display === 'none') return;
  if (nvd.loading && !nvd.data.length) { pane.innerHTML = '<div class="loading"><div class="spinner"></div>Loading CVEs published in the last ' + SX.vulnDays + ' day(s) from NVD...</div>'; return; }
  if (nvd.err && !nvd.data.length) { pane.innerHTML = '<div class="loading">Could not load NVD data: ' + esc(nvd.err) + '<br><span class="small">NVD limits anonymous requests &mdash; try again in a minute.</span><br><br><button class="btn btn-ghost" id="nvdRetry">Retry</button></div>'; $('nvdRetry').onclick = () => { nvd.err = ''; loadNvd(); }; return; }
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 };
  nvd.data.forEach(v => { const k = counts.hasOwnProperty(v.sev) ? v.sev : 'UNKNOWN'; counts[k]++; });
  const q = nvd.q.toLowerCase();
  const rows = nvd.data.filter(v => (nvd.sev === 'ALL' || v.sev === nvd.sev || (nvd.sev === 'UNKNOWN' && !['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(v.sev))) && (!q || (v.id + ' ' + v.d).toLowerCase().includes(q)))
    .sort((a, b) => (kevSet.has(b.id) - kevSet.has(a.id)) || (b.score - a.score) || b.pub.localeCompare(a.pub));
  const sc = { CRITICAL: '#dc2626', HIGH: '#ea580c', MEDIUM: '#ca8a04', LOW: '#16a34a', UNKNOWN: '#64748b' };
  const shown = rows.slice(0, 600);
  pane.innerHTML =
    '<div class="note">CVEs published to NVD in the last ' + SX.vulnDays + ' day(s)' + (nvd.loading ? ' &mdash; loading ' + esc(nvd.progress || '') + '...' : '') + '. Sorted: KEV first, then CVSS score.</div>' +
    '<div class="sev">' + Object.keys(counts).map(k => '<button data-sev="' + k + '" class="' + (nvd.sev === k ? 'on' : '') + '" style="--sc:' + sc[k] + '"><div class="l">' + (k === 'UNKNOWN' ? 'Not scored' : k) + '</div><div class="v">' + counts[k] + '</div></button>').join('') + '</div>' +
    '<input class="msearch" id="nvdQ" placeholder="Search CVE ID or description (vendor, product...)">' +
    '<div class="table-wrap"><table class="vt"><thead><tr><th>CVE</th><th>Published</th><th>Severity</th><th>CVSS</th><th>Description</th></tr></thead><tbody>' +
    shown.map(v => '<tr><td style="white-space:nowrap"><a href="https://nvd.nist.gov/vuln/detail/' + esc(v.id) + '" target="_blank" rel="noopener"><b>' + esc(v.id) + '</b></a>' + (kevSet.has(v.id) ? ' <span class="badge b-kev">KEV</span>' : '') + '</td><td style="white-space:nowrap">' + esc(v.pub.slice(0, 10)) + '</td><td><span class="badge b-' + esc(v.sev) + '">' + (v.sev === 'UNKNOWN' ? 'Awaiting' : esc(v.sev)) + '</span></td><td>' + (v.score ? '<b>' + v.score.toFixed(1) + '</b>' : '<span class="muted">-</span>') + '</td><td class="desc">' + esc(v.d) + '</td></tr>').join('') +
    '</tbody></table></div>' + (rows.length > shown.length ? '<div class="note">Showing the top ' + shown.length + ' of ' + rows.length + ' &mdash; narrow it with the search or a severity card.</div>' : '');
  const inp = $('nvdQ'); inp.value = nvd.q;
  inp.oninput = () => { nvd.q = inp.value; renderNvd(); const i2 = $('nvdQ'); i2.focus(); i2.setSelectionRange(i2.value.length, i2.value.length); };
}

/* Feeds */
function openFeeds() {
  const order = { Failed: 0, Blocked: 1, Empty: 2, OK: 3 };
  const rows = FEEDS.slice().sort((a, b) => (order[a.status] - order[b.status]) || (b.matched - a.matched));
  const cls = s => s === 'OK' ? 'b-ok' : (s === 'Empty' ? 'b-warn' : 'b-bad');
  $('feedsBody').innerHTML = '<div class="note">Status of every feed in this run. "In window" = items published in the last ' + SX.days + ' day(s); "Matched" = items kept after keyword / scope matching.</div>' +
    '<div class="table-wrap"><table class="vt"><thead><tr><th>Feed</th><th>Status</th><th>Items</th><th>In window</th><th>Matched</th><th>Notes</th></tr></thead><tbody>' +
    rows.map(f => '<tr><td><b>' + esc(f.name) + '</b><div class="muted small">' + esc(f.url) + '</div></td><td><span class="badge ' + cls(f.status) + '">' + esc(f.status) + '</span></td><td>' + (f.items || 0) + '</td><td>' + (f.inWindow || 0) + '</td><td><b>' + (f.matched || 0) + '</b></td><td class="desc">' + esc(f.msg || '') + '</td></tr>').join('') +
    '</tbody></table></div>';
  openModal('mFeeds');
}

/* Export */
function exportCsv() {
  const q = v => '"' + String(v == null ? '' : v).replace(/"/g, '""') + '"';
  const lines = [['Date', 'Source', 'Title', 'Scopes', 'Keywords', 'MITRE', 'CVEs', 'Link'].map(q).join(',')];
  current.forEach(x => lines.push([x.d, x.src, x.t, x.c.map(c => catById[c] ? catById[c].name : c).join('; '), x.k.join(', '), x.m.map(m => m + ' ' + mName(m)).join('; '), x.cve.join('; '), x.u].map(q).join(',')));
  const blob = new Blob(['\ufeff' + lines.join('\r\n')], { type: 'text/csv;charset=utf-8' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'Soldier-X_' + (state.scope === 'all' ? 'all' : state.scope) + '_' + new Date().toISOString().slice(0, 10) + '.csv';
  document.body.appendChild(a); a.click(); a.remove();
  toast(current.length + ' article(s) exported');
}

/* ---------- theme ---------- */
function applyTheme(t) { document.documentElement.setAttribute('data-theme', t); try { localStorage.setItem('sx-theme', t); } catch (e) {} }
try { const t = localStorage.getItem('sx-theme'); if (t === 'light' || t === 'dark') document.documentElement.setAttribute('data-theme', t); } catch (e) {}

/* ---------- events ---------- */
let qTimer = null;
$('q').addEventListener('input', e => { clearTimeout(qTimer); qTimer = setTimeout(() => { state.q = e.target.value.trim(); render(); }, 160); });
$('dateSel').onchange = e => { state.days = e.target.value; render(); };
$('statusSel').onchange = e => { state.status = e.target.value; render(); };
$('sortSel').onchange = e => { state.sort = e.target.value; render(); };
$('btnMore').onclick = () => { state.limit += 100; render(true); };
$('btnMitre').onclick = openMitre;
$('btnVuln').onclick = () => openVuln('kev');
$('btnFeeds').onclick = openFeeds;
$('btnExport').onclick = exportCsv;
$('themeBtn').onclick = () => { applyTheme(document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark'); renderCharts(current); };
$('mitreQ').oninput = renderMitre;
if (!SX.trackNew) $('statusSel').disabled = true;

document.addEventListener('click', e => {
  const t = e.target.closest('[data-scope],[data-tech],[data-ai],[data-clear],[data-act],[data-close],[data-tac],[data-filter-tech],[data-filter-cve],[data-more],[data-tab],[data-sev]');
  if (!t) { if (e.target.classList.contains('modal')) closeModals(); return; }
  const d = t.dataset;
  if (d.close !== undefined) return closeModals();
  if (d.scope) { state.scope = (state.scope === d.scope && d.scope !== 'all') ? 'all' : d.scope; render(); return window.scrollTo({ top: 0, behavior: 'smooth' }); }
  if (d.tech && !t.closest('.modal')) { state.tech = d.tech; render(); return; }
  if (d.ai) return openAI(d.ai, ITEMS[+d.i]);
  if (d.clear) { if (d.clear === 'q') { state.q = ''; $('q').value = ''; } else state[d.clear] = null; return render(); }
  if (d.act) { if (d.act === 'mitre') return openMitre(); if (d.act === 'feeds') return openFeeds(); return openVuln(d.act); }
  if (d.tac) { mitreTactic = mitreTactic === d.tac ? null : d.tac; return renderMitre(); }
  if (d.filterTech) { state.tech = d.filterTech; closeModals(); render(); return; }
  if (d.filterCve) { state.cve = d.filterCve; closeModals(); render(); return; }
  if (d.more !== undefined) { const ul = t.previousElementSibling; ul.hidden = !ul.hidden; t.textContent = ul.hidden ? 'Show more' : 'Show less'; return; }
  if (d.tab) return showTab(d.tab);
  if (d.sev) { nvd.sev = nvd.sev === d.sev ? 'ALL' : d.sev; return renderNvd(); }
});
document.addEventListener('keydown', e => {
  if (e.key === 'Escape') closeModals();
  if (e.key === '/' && document.activeElement.tagName !== 'INPUT') { e.preventDefault(); $('q').focus(); }
});

/* ---------- init ---------- */
$('metaWindow').textContent = 'last ' + SX.days + ' day' + (SX.days === 1 ? '' : 's');
$('metaGen').textContent = SX.generated;
readHash();
$('q').value = state.q;
render();
})();
</script>
</body>
</html>
'@

$Html = $Template.Replace('__SX_DATA__', $Json)
[System.IO.File]::WriteAllText($HtmlPath, $Html, (New-Object System.Text.UTF8Encoding($false)))

# =====================================================================
#  SUMMARY
# =====================================================================
$ok = @($FeedStatus | Where-Object { $_.status -eq 'OK' }).Count
$bad = @($FeedStatus | Where-Object { $_.status -ne 'OK' })
$mitreCount = @($Sorted | ForEach-Object { $_.Mitre } | Select-Object -Unique).Count
$cveCount = @($Sorted | ForEach-Object { $_.CVEs } | Select-Object -Unique).Count

Write-Host ''
Write-Host '[+] Soldier-X report generated successfully!' -ForegroundColor Green
Write-Host "    CSV : $CsvPath" -ForegroundColor Cyan
Write-Host "    HTML: $HtmlPath" -ForegroundColor Cyan
Write-Host ''
Write-Host '    Summary' -ForegroundColor Yellow
Write-Host ("      Window             : last {0} day(s)" -f $Days)
Write-Host ("      New articles       : {0}" -f $NewLinksCount) -ForegroundColor Green
Write-Host ("      Duplicates skipped : {0}" -f $DuplicatesSkipped)
Write-Host ("      Total in report    : {0}" -f $Sorted.Count)
Write-Host ("      CVEs mentioned     : {0}  (KEV added in window: {1})" -f $cveCount, $KevRecent.Count)
Write-Host ("      MITRE techniques   : {0}" -f $mitreCount) -ForegroundColor Magenta
Write-Host ("      Feeds online       : {0}/{1}" -f $ok, $FeedStatus.Count)
if ($bad.Count -gt 0) {
    Write-Host '      Feeds with problems:' -ForegroundColor DarkYellow
    foreach ($b in $bad) { Write-Host ("        - {0} [{1}] {2}" -f $b.name, $b.status, $b.msg) -ForegroundColor DarkYellow }
}
Write-Host ''
Write-Host 'Opening the HTML report...' -ForegroundColor Yellow
Start-Process $HtmlPath
