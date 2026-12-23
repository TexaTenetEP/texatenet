"""
tools_catalog.py - every tool the platform needs, with a card for each.

Nothing here runs. This is the list of what must run, and the promise
that no tool runs without a card describing it first.
"""

_FIELDS = (
    "id", "name", "layer", "what", "touches", "methods",
    "requests_per_host", "danger", "cost", "proves",
    "target", "status", "gate_needed", "owner",
)

_LAYERS = (
    "platform", "discovery", "mapping", "attack",
    "proof", "remediation", "intent", "other",
)

_STATUSES = ("working", "ready", "needs-gate", "planned")

_DANGERS = (
    "read-only",
    "read-only, noisy",
    "read-write, reversible",
)

_COSTS = ("free", "money per month")

_TARGETS = (
    "platform", "web", "cloud", "repo", "network",
    "mobile", "ai", "email", "container", "intent",
)

_ROWS = (
    # ---- layer 0 -----
    ("0.1", "tool_registry", "platform",
     "Keeps a card for every tool before it is allowed to run.",
     "this catalog file", "none", 0, "read-only", "free",
     "no tool runs undocumented",
     "platform", "working", "", "tools_catalog.py"),
    ("0.2", "runner", "platform",
     "The only door between a tool and the network.",
     "every tool call", "all", 0, "read-only", "free",
     "scope is enforced by the platform, not by the tool",
     "platform", "ready", "", "toolkit.py"),
    ("0.3", "request_budget_guard", "platform",
     "Stops a tool that sends more requests than its card allows.",
     "in memory", "none", 0, "read-only", "free",
     "no tool can hammer a customer",
     "platform", "ready", "", "toolkit.py"),
    ("0.4", "kill_switch_propagation", "platform",
     "Stops every running tool the moment the kill file appears.",
     "checks the kill file", "none", 0, "read-only", "free",
     "stopping is immediate and total",
     "platform", "ready", "", "gate.py"),
    ("0.5", "finding_state_machine", "platform",
     "Tracks a finding from new to confirmed to fixed.",
     "the notebook", "none", 0, "read-only", "free",
     "nothing goes stale silently",
     "platform", "ready", "", "notebook.py"),
    ("0.6", "deduplicator", "platform",
     "Groups findings that share one root cause.",
     "the notebook", "none", 0, "read-only", "free",
     "one flaw is one ticket, not forty",
     "platform", "ready", "", "notebook.py"),
    ("0.7", "scope_approval_record", "platform",
     "Stores who approved the scope and until when.",
     "a signed file", "none", 0, "read-only", "free",
     "authorization is written and has an expiry",
     "platform", "ready", "", "scope.json"),
    ("0.8", "scheduler", "platform",
     "Runs the hunt on a timer so testing is continuous.",
     "GitHub Actions", "none", 0, "read-only", "free",
     "results do not go stale",
     "platform", "ready",
     "add a timed schedule to the workflow",
     ".github/workflows/hunt.yml"),
    ("0.9", "artifact_publisher", "platform",
     "Saves the notebook and the evidence for download.",
     "the workflow run", "none", 0, "read-only", "free",
     "evidence survives the run",
     "platform", "ready",
     "add an upload step to the workflow",
     ".github/workflows"),
    ("0.10", "html_report", "platform",
     "Turns findings into a page a customer can read.",
     "the notebook", "none", 0, "read-only", "free",
     "a non-technical person can act on it",
     "platform", "ready", "", "report.py"),
    ("0.11", "engagement_isolation", "platform",
     "Keeps two customers' evidence apart.",
     "the notebook and evidence folders", "none", 0, "read-only", "free",
     "customer A never sees customer B",
     "platform", "ready", "", "notebook.py"),
    ("0.12", "notification", "platform",
     "Tells a human when something critical is found.",
     "email through a free relay", "none", 0, "read-only", "free",
     "a critical is noticed without checking",
     "platform", "ready",
     "needs one repository secret for the relay",
     "notify.py"),
    # ---- layer 1 -----
    ("1.1", "certificate_transparency", "discovery",
     "Reads the public list of every certificate issued for a domain.",
     "one outside HTTPS call", "GET", 1, "read-only", "free",
     "names nobody told us about",
     "web", "ready",
     "let the Gate contact approved intel hosts",
     "discovery.py"),
    ("1.2", "dns_brute_force", "discovery",
     "Tries common names and keeps the ones that answer.",
     "HTTP probes", "GET", 200, "read-only", "free",
     "hidden names that respond",
     "web", "ready", "", "discovery.py"),
    ("1.3", "dns_record_reader", "discovery",
     "Reads the address records for a name.",
     "DNS lookups", "DNS", 10, "read-only", "free",
     "names pointing at nothing",
     "web", "needs-gate",
     "name and text records need DNS over HTTPS",
     "discovery.py"),
    ("1.4", "email_authentication", "discovery",
     "Checks SPF, DKIM and DMARC.",
     "DNS text records", "DNS", 5, "read-only", "free",
     "email that can be forged as the customer",
     "email", "needs-gate",
     "needs DNS text records",
     "discovery.py"),
    ("1.5", "zone_transfer", "discovery",
     "Asks a nameserver for the whole domain.",
     "one DNS connection", "DNS", 1, "read-only", "free",
     "the entire domain leaked at once",
     "web", "needs-gate", "needs a raw DNS connection", "discovery.py"),
    ("1.6", "subdomain_takeover", "discovery",
     "Finds a name still pointing at a service that was deleted.",
     "DNS plus one HTTP request", "DNS, GET", 2, "read-only", "free",
     "an attacker can claim the name outright",
     "web", "needs-gate", "needs name records", "discovery.py"),
    ("1.7", "address_ownership", "discovery",
     "Checks which address ranges really belong to the customer.",
     "one outside HTTPS call", "GET", 1, "read-only", "free",
     "assets we did not know were theirs",
     "web", "ready",
     "let the Gate contact approved intel hosts",
     "discovery.py"),
    ("1.8", "reverse_address_lookup", "discovery",
     "Finds machine names behind a bare address.",
     "DNS reverse lookups", "DNS", 5, "read-only", "free",
     "machines hidden behind numbers",
     "web", "needs-gate", "needs reverse DNS", "discovery.py"),
    ("1.9", "port_scan", "discovery",
     "Finds which network ports answer.",
     "raw network connections", "TCP", 200, "read-only, noisy", "free",
     "machines listening where nobody expected",
     "web", "needs-gate",
     "the Gate only speaks HTTP today",
     "discovery.py"),
    ("1.10", "service_banner", "discovery",
     "Reads what software answers on an open port.",
     "raw network connections", "TCP", 50, "read-only, noisy", "free",
     "software names and versions",
     "web", "needs-gate", "needs raw connections", "discovery.py"),
    ("1.11", "certificate_check", "discovery",
     "Checks expiry, host name match and signing.",
     "the secure handshake", "none", 1, "read-only", "free",
     "expired or mis-named certificates",
     "web", "needs-gate",
     "the Gate must return certificate details",
     "gate.py"),
    ("1.12", "transport_configuration", "discovery",
     "Checks which protocols and ciphers are offered.",
     "the secure handshake", "none", 3, "read-only", "free",
     "dead protocols still accepted",
     "web", "needs-gate", "needs raw socket control", "gate.py"),
    ("1.13", "technology_fingerprint", "discovery",
     "Works out the stack from headers, cookies and errors.",
     "one HTTP response", "GET", 1, "read-only", "free",
     "what we are actually attacking",
     "web", "ready", "", "mapping.py"),
    ("1.14", "published_path_reader", "discovery",
     "Reads robots, sitemap and security files.",
     "two HTTP responses", "GET", 3, "read-only", "free",
     "paths the customer chose to publish",
     "web", "ready", "", "mapping.py"),
    ("1.15", "historical_url_lookup", "discovery",
     "Reads the public archive of old pages for a domain.",
     "one outside HTTPS call", "GET", 1, "read-only", "free",
     "pages that existed and no longer do",
     "web", "ready",
     "let the Gate contact approved intel hosts",
     "discovery.py"),
    ("1.16", "cloud_storage_discovery", "discovery",
     "Looks for public storage buckets.",
     "the cloud interface", "GET", 30, "read-only", "free",
     "data published without a login",
     "cloud", "planned", "needs a cloud account", "discovery.py"),
    ("1.17", "code_host_surface", "discovery",
     "Reads a code host's public organisation and repository list.",
     "the code host interface", "GET", 20, "read-only", "free",
     "source and build configuration we did not know about",
     "repo", "planned", "needs a free interface token", "discovery.py"),
    ("1.18", "surface_diff", "discovery",
     "Compares today's surface with the last run.",
     "the notebook", "none", 0, "read-only", "free",
     "what changed since last night",
     "platform", "ready", "", "notebook.py"),
    ("1.19", "web_discovery", "discovery",
     "Finds which web addresses exist under a domain.",
     "GET on each name under the domain", "GET", 60, "read-only", "free",
     "the list of things an attacker can aim at",
     "web", "working", "", "scanner.py"),
    # ---- layer 2 -----
    ("2.1", "path_discovery", "mapping",
     "Knocks on addresses where config and backups are left.",
     "HTTP probes", "GET", 30, "read-only", "free",
     "files never meant to be public",
     "web", "ready", "", "attack.py"),
    ("2.2", "script_bundle_harvest", "mapping",
     "Reads JavaScript files for addresses and keys.",
     "one to ten HTTP responses", "GET", 10, "read-only", "free",
     "endpoints and secrets inside the browser code",
     "web", "ready", "", "mapping.py"),
    ("2.3", "api_schema_reader", "mapping",
     "Reads an OpenAPI or Swagger document.",
     "one HTTP response", "GET", 1, "read-only", "free",
     "the whole interface surface at once",
     "web", "ready", "", "mapping.py"),
    ("2.4", "graphql_introspection", "mapping",
     "Asks a service to describe its own data types.",
     "one HTTP request", "POST", 1, "read-only", "free",
     "every type, query and change available",
     "web", "ready", "", "mapping.py"),
    ("2.5", "parameter_discovery", "mapping",
     "Finds inputs the application accepts.",
     "HTTP probes", "GET", 40, "read-only", "free",
     "places an attacker can put data",
     "web", "ready", "", "mapping.py"),
    ("2.6", "host_name_discovery", "mapping",
     "Tries different names on one address.",
     "HTTP probes", "GET", 20, "read-only", "free",
     "several sites sharing one machine",
     "web", "ready", "", "mapping.py"),
    ("2.7", "form_finder", "mapping",
     "Finds forms and input boxes.",
     "one HTTP response", "GET", 1, "read-only", "free",
     "where data enters the application",
     "web", "ready", "", "mapping.py"),
    ("2.8", "auth_boundary_map", "mapping",
     "Compares public and protected addresses.",
     "HTTP probes", "GET", 20, "read-only", "free",
     "what is really behind the login",
     "web", "ready", "", "mapping.py"),
    ("2.9", "session_analysis", "mapping",
     "Reads how identity is carried between pages.",
     "HTTP responses", "GET", 5, "read-only", "free",
     "tokens that outlive they should",
     "web", "ready", "", "mapping.py"),
    ("2.10", "redirect_graph", "mapping",
     "Records every hop a request takes.",
     "the evidence file", "none", 0, "read-only", "free",
     "redirects leaving the approved scope",
     "platform", "ready", "", "gate.py"),
    ("2.11", "error_surface_probe", "mapping",
     "Asks for a nonsense address and reads the error.",
     "one HTTP response", "GET", 1, "read-only", "free",
     "code paths and file locations leaking",
     "web", "ready", "", "attack.py"),
    ("2.12", "rate_limit_discovery", "mapping",
     "Sends repeats and watches for throttling.",
     "HTTP probes", "GET", 20, "read-only", "free",
     "whether anything is limited at all",
     "web", "ready", "", "attack.py"),
    ("2.13", "cors_policy_map", "mapping",
     "Reads who is allowed to read the responses.",
     "three HTTP responses", "GET", 3, "read-only", "free",
     "cross-site readers of our data",
     "web", "ready", "", "attack.py"),
    ("2.14", "endpoint_inventory_diff", "mapping",
     "Compares known endpoints with discovered ones.",
     "the notebook", "none", 0, "read-only", "free",
     "new endpoints appearing",
     "platform", "ready", "", "notebook.py"),
    # ---- layer 3 -----
    ("3.1", "cross_tenant_object_access", "attack",
     "Reads the same record as two different customers.",
     "two HTTP responses", "GET", 4, "read-only", "free",
     "customer A can read customer B's records",
     "web", "ready",
     "needs two record numbers from the customer",
     "attack.py"),
    ("3.2", "object_id_enumeration", "attack",
     "Changes a record number and sees whose data returns.",
     "HTTP probes", "GET", 30, "read-only", "free",
     "ownership not checked on read",
     "web", "ready", "", "attack.py"),
    ("3.3", "function_authorization_check", "attack",
     "Replays an admin action as a small role.",
     "HTTP requests", "GET, POST", 20, "read-only", "free",
     "a small role doing a large job",
     "web", "ready", "", "attack.py"),
    ("3.4", "sql_injection_probe", "attack",
     "Puts careful characters into inputs and watches.",
     "HTTP probes", "GET, POST", 40, "read-only", "free",
     "the database reachable from an input",
     "web", "ready", "", "attack.py"),
    ("3.5", "command_injection_probe", "attack",
     "Puts shell markers into inputs and watches.",
     "HTTP probes", "GET, POST", 30, "read-only", "free",
     "the shell reachable from an input",
     "web", "ready", "", "attack.py"),
    ("3.6", "server_side_request_probe", "attack",
     "Asks the server to fetch a place we name.",
     "HTTP probes", "GET, POST", 20, "read-only", "free",
     "the server will act for the attacker",
     "web", "ready", "", "attack.py"),
    ("3.7", "metadata_reachability", "attack",
     "Asks the server to fetch its own cloud description.",
     "HTTP probes", "GET", 5, "read-only", "free",
     "cloud credentials readable from the server",
     "cloud", "ready", "", "attack.py"),
    ("3.8", "reflected_input_probe", "attack",
     "Sends a marker back and watches for an echo.",
     "HTTP probes", "GET", 20, "read-only", "free",
     "content the browser will run",
     "web", "ready", "", "attack.py"),
    ("3.9", "stored_content_probe", "attack",
     "Saves a marker and reads it back later.",
     "HTTP requests", "GET, POST", 10, "read-only", "free",
     "content that persists and runs again",
     "web", "ready", "", "attack.py"),
    ("3.10", "template_injection_probe", "attack",
     "Sends template markers into inputs.",
     "HTTP probes", "GET, POST", 20, "read-only", "free",
     "the server renders attacker input",
     "web", "ready", "", "attack.py"),
    ("3.11", "path_traversal_probe", "attack",
     "Asks for files above the intended folder.",
     "HTTP probes", "GET", 30, "read-only", "free",
     "files outside the intended folder",
     "web", "ready", "", "attack.py"),
    ("3.12", "open_redirect_probe", "attack",
     "Sends our own address as a redirect target.",
     "HTTP responses", "GET", 15, "read-only", "free",
     "our trust lent to another site",
     "web", "ready", "", "attack.py"),
    ("3.13", "cors_misconfiguration", "attack",
     "Sends a made-up origin and reads the answer.",
     "HTTP responses", "GET", 3, "read-only", "free",
     "another site reading signed-in data",
     "web", "ready", "", "attack.py"),
    ("3.14", "csrf_token_check", "attack",
     "Submits a form without a token and watches.",
     "HTTP requests", "POST", 10, "read-write, reversible", "free",
     "forms submittable from anywhere",
     "web", "ready", "", "attack.py"),
    ("3.15", "cookie_flag_check", "attack",
     "Reads the flags on every cookie the site sets.",
     "one HTTP response", "GET", 1, "read-only", "free",
     "cookies readable by scripts or sniffable",
     "web", "working", "", "attack.py"),
    ("3.16", "security_header_check", "attack",
     "Lists the browser protections that are missing or weak.",
     "one HTTP response", "GET", 1, "read-only", "free",
     "missing protections on every page",
     "web", "working", "", "attack.py"),
    ("3.17", "token_analysis", "attack",
     "Reads the structure of session tokens.",
     "HTTP responses", "GET", 5, "read-only", "free",
     "unsigned or long-lived tokens",
     "web", "ready", "", "attack.py"),
    ("3.18", "login_flow_check", "attack",
     "Walks the login and redirect steps.",
     "HTTP requests", "GET, POST", 15, "read-only", "free",
     "redirect and token handling flaws",
     "web", "ready", "", "attack.py"),
    ("3.19", "account_enumeration", "attack",
     "Compares answers for known and unknown names.",
     "HTTP probes", "GET, POST", 20, "read-only", "free",
     "user names leaking",
     "web", "ready", "", "attack.py"),
    ("3.20", "brute_force_resistance", "attack",
     "Sends repeats and watches for a lockout.",
     "HTTP probes", "POST", 30, "read-only", "free",
     "no limit on guessing",
     "web", "ready", "", "attack.py"),
    ("3.21", "host_header_injection", "attack",
     "Sends a made-up name and reads the response.",
     "HTTP responses", "GET", 10, "read-only", "free",
     "links built with an attacker's address",
     "web", "ready", "", "attack.py"),
    ("3.22", "cache_deception_probe", "attack",
     "Adds a path suffix and watches what the cache serves.",
     "HTTP responses", "GET", 10, "read-only", "free",
     "private pages served from a shared cache",
     "web", "ready", "", "attack.py"),
    ("3.23", "request_smuggling_probe", "attack",
     "Confuses where one request ends and the next begins.",
     "raw HTTP", "GET", 15, "read-only, noisy", "free",
     "two systems reading one request differently",
     "web", "needs-gate",
     "the Gate must control the raw request line",
     "gate.py"),
    ("3.24", "information_disclosure_sweep", "attack",
     "Reads pages for keys, traces, paths and email addresses.",
     "HTTP responses", "GET", 1, "read-only", "free",
     "things left in public that should not be",
     "web", "working", "", "attack.py"),
    ("3.25", "mass_assignment_probe", "attack",
     "Sends extra fields and watches what gets saved.",
     "HTTP requests", "POST, PUT", 10, "read-write, reversible", "free",
     "fields a user was never meant to set",
     "web", "ready", "", "attack.py"),
    ("3.26", "race_condition_probe", "attack",
     "Sends the same request twice at the same moment.",
     "parallel HTTP", "POST", 10, "read-only", "free",
     "checks that pass twice together",
     "web", "ready", "", "attack.py"),
    # ---- layer 4 -----
    ("4.1", "replay_pack", "proof",
     "Writes the exact request and response for a finding.",
     "the evidence file", "none", 0, "read-only", "free",
     "a human can rerun it exactly",
     "platform", "ready", "", "report.py"),
    ("4.2", "evidence_redaction", "proof",
     "Removes secrets before evidence is shared.",
     "the evidence file", "none", 0, "read-only", "free",
     "evidence does not leak the thing it found",
     "platform", "ready", "", "report.py"),
    ("4.3", "root_cause_grouping", "proof",
     "Groups findings that share one cause.",
     "the notebook", "none", 0, "read-only", "free",
     "one ticket per real problem",
     "platform", "ready", "", "notebook.py"),
    ("4.4", "false_positive_suppression", "proof",
     "Hides a finding only with a written reason.",
     "the notebook", "none", 0, "read-only", "free",
     "noise is killed honestly, not silently",
     "platform", "ready", "", "notebook.py"),
    ("4.5", "exploitability_scoring", "proof",
     "Scores how usable a finding really is.",
     "the notebook", "none", 0, "read-only", "free",
     "severity is not a guess",
     "platform", "ready", "", "brain.py"),
    ("4.6", "fixed_state_retest", "proof",
     "Runs a finding again after a fix.",
     "HTTP probes", "GET", 1, "read-only", "free",
     "the fix actually closed it",
     "platform", "ready", "", "attack.py"),
    ("4.7", "screenshot", "proof",
     "Draws the page so a person can see the flaw.",
     "a browser in the build", "none", 0, "read-only", "free",
     "a picture a customer understands",
     "platform", "planned",
     "needs a browser step in the build",
     "report.py"),
    ("4.8", "exploit_recording", "proof",
     "Records the steps as a short animation.",
     "a browser in the build", "none", 0, "read-only", "free",
     "irresistible on a sales call",
     "platform", "planned",
     "needs a browser step in the build",
     "report.py"),
    ("4.9", "signed_report", "proof",
     "Timestamps and signs the report.",
     "the report file", "none", 0, "read-only", "free",
     "proof of what we knew and when",
     "platform", "ready", "", "report.py"),
    # ---- layer 5 -----
    ("5.1", "code_locator", "remediation",
     "Finds the file and the pattern behind a finding.",
     "the customer's repository", "none", 0, "read-only", "free",
     "where to change, not just what is wrong",
     "repo", "ready",
     "needs the repository readable",
     "report.py"),
    ("5.2", "patch_suggestion", "remediation",
     "Writes the change that closes the finding.",
     "the customer's repository", "none", 0, "read-only", "free",
     "a fix, not just a report",
     "repo", "ready", "", "report.py"),
    ("5.3", "pull_request_opener", "remediation",
     "Opens the change as a pull request.",
     "the code host interface", "POST", 1, "read-write, reversible", "free",
     "remediation a human only has to approve",
     "repo", "planned",
     "needs a free interface token",
     "report.py"),
    ("5.4", "post_fix_retest", "remediation",
     "Runs the finding again after the change is merged.",
     "HTTP probes", "GET", 1, "read-only", "free",
     "confirmed closed",
     "platform", "ready", "", "attack.py"),
    ("5.5", "regression_watch", "remediation",
     "Watches a closed finding on every run.",
     "the notebook", "none", 0, "read-only", "free",
     "it comes back and we notice",
     "platform", "ready", "", "notebook.py"),
    ("5.6", "dependency_bump", "remediation",
     "Proposes a version change for an old library.",
     "the code host interface", "POST", 1, "read-write, reversible", "free",
     "known-vulnerable libraries removed",
     "repo", "planned",
     "needs a free interface token",
     "report.py"),
    ("5.7", "secret_rotation_helper", "remediation",
     "Checks an exposed key has really been replaced.",
     "HTTP probes", "GET", 5, "read-only", "free",
     "the old key no longer works",
     "web", "ready", "", "attack.py"),
    # ---- layer 6 -----
    ("6.1", "exploited_vulnerability_feed", "intent",
     "Reads the public list of flaws being attacked now.",
     "one outside HTTPS call", "GET", 1, "read-only", "free",
     "what attackers are doing this week",
     "intent", "ready",
     "let the Gate contact approved intel hosts",
     "intent.py"),
    ("6.2", "asset_to_flaw_match", "intent",
     "Matches our own assets against that list.",
     "the notebook", "none", 0, "read-only", "free",
     "this flaw hits you today",
     "intent", "ready", "", "intent.py"),
    ("6.3", "public_exploit_check", "intent",
     "Checks whether a working exploit is published.",
     "one outside HTTPS call", "GET", 5, "read-only", "free",
     "exploitable or merely theoretical",
     "intent", "ready",
     "let the Gate contact approved intel hosts",
     "intent.py"),
    ("6.4", "stack_advisory_feed", "intent",
     "Reads advisories for the libraries we use.",
     "one outside HTTPS call", "GET", 5, "read-only", "free",
     "new problems in our own stack",
     "intent", "ready",
     "let the Gate contact approved intel hosts",
     "intent.py"),
    ("6.5", "vendor_bulletin_watcher", "intent",
     "Watches vendor security pages for changes.",
     "one outside HTTPS call", "GET", 5, "read-only", "free",
     "upstream knows before we do",
     "intent", "ready",
     "let the Gate contact approved intel hosts",
     "intent.py"),
    ("6.6", "interest_ranking", "intent",
     "Ranks findings by what attackers are after.",
     "the notebook", "none", 0, "read-only", "free",
     "where to spend human attention",
     "intent", "ready", "", "brain.py"),
    ("6.7", "reasoning_layer", "intent",
     "Reads the evidence and chooses the next move.",
     "an outside service", "POST", 0, "read-only", "money per month",
     "nothing directly, it makes every other tool smarter",
     "intent", "planned",
     "needs an API key and a budget",
     "brain.py"),
    ("6.8", "plain_language_narrative", "intent",
     "Writes the finding as a story a customer can read.",
     "an outside service", "POST", 0, "read-only", "money per month",
     "a customer can act without a security background",
     "intent", "planned",
     "needs an API key and a budget",
     "report.py"),
    # ---- layer 7 -----
    ("7.1", "cloud_policy_breadth", "other",
     "Reads cloud permissions and flags the broad ones.",
     "the cloud interface", "GET", 20, "read-only", "free",
     "accounts that can do far too much",
     "cloud", "planned", "needs a cloud account", "other.py"),
    ("7.2", "public_cloud_objects", "other",
     "Lists storage objects that anyone can read.",
     "the cloud interface", "GET", 20, "read-only", "free",
     "data published without a login",
     "cloud", "planned", "needs a cloud account", "other.py"),
    ("7.3", "network_exposure_rules", "other",
     "Reads firewall rules and flags the open ones.",
     "the cloud interface", "GET", 20, "read-only", "free",
     "machines open to the whole internet",
     "cloud", "planned", "needs a cloud account", "other.py"),
    ("7.4", "encryption_and_logging", "other",
     "Checks storage encryption and log retention.",
     "the cloud interface", "GET", 10, "read-only", "free",
     "data unencrypted or untracked",
     "cloud", "planned", "needs a cloud account", "other.py"),
    ("7.5", "privileged_containers", "other",
     "Finds containers running as the most powerful user.",
     "the cluster interface", "GET", 20, "read-only", "free",
     "one flaw reaching the whole machine",
     "container", "planned", "needs cluster access", "other.py"),
    ("7.6", "host_path_mounts", "other",
     "Finds containers allowed into the host filesystem.",
     "the cluster interface", "GET", 10, "read-only", "free",
     "the host reachable from a container",
     "container", "planned", "needs cluster access", "other.py"),
    ("7.7", "service_account_breadth", "other",
     "Reads what each service account is allowed to do.",
     "the cluster interface", "GET", 20, "read-only", "free",
     "permissions far wider than needed",
     "container", "planned", "needs cluster access", "other.py"),
    ("7.8", "image_provenance", "other",
     "Checks where container images come from.",
     "the cluster interface", "GET", 10, "read-only", "free",
     "code we did not choose",
     "container", "planned", "needs cluster access", "other.py"),
    ("7.9", "secrets_in_history", "other",
     "Reads repository history for exposed keys.",
     "the code host interface", "GET", 20, "read-only", "free",
     "keys still sitting in old commits",
     "repo", "planned", "needs a free interface token", "other.py"),
    ("7.10", "branch_protection_check", "other",
     "Checks whether the protections can be walked around.",
     "the code host interface", "GET", 10, "read-only", "free",
     "the main branch changed without review",
     "repo", "planned", "needs a free interface token", "other.py"),
    ("7.11", "workflow_script_injection", "other",
     "Looks for build steps that run a stranger's text.",
     "the repository files", "none", 0, "read-only", "free",
     "an outsider's change running our secrets",
     "repo", "ready", "", "other.py"),
    ("7.12", "dependency_confusion", "other",
     "Checks whether a package name can be hijacked.",
     "the package lists", "none", 0, "read-only", "free",
     "a package we install that is not ours",
     "repo", "ready", "", "other.py"),
    ("7.13", "open_port_inventory", "other",
     "Lists what is listening inside a network.",
     "raw network connections", "TCP", 100, "read-only, noisy", "free",
     "machines nobody documented",
     "network", "planned",
     "needs raw connections through the Gate",
     "other.py"),
    ("7.14", "lateral_path_check", "other",
     "Finds routes between machines that should not reach.",
     "raw network connections", "TCP", 50, "read-only", "free",
     "one machine reaching another it should not",
     "network", "planned",
     "needs raw connections through the Gate",
     "other.py"),
    ("7.15", "stale_account_check", "other",
     "Finds accounts nobody is using any more.",
     "the directory interface", "GET", 20, "read-only", "free",
     "doors nobody closed",
     "network", "planned", "needs directory access", "other.py"),
    ("7.16", "app_hardcoded_secrets", "other",
     "Reads a mobile app for keys baked into it.",
     "the app package", "none", 0, "read-only", "free",
     "secrets in an app anyone can download",
     "mobile", "planned", "needs an app package to read", "other.py"),
    ("7.17", "app_storage_and_traffic", "other",
     "Checks where an app keeps data and how it talks.",
     "the app package plus HTTP", "GET", 10, "read-only", "free",
     "data on the phone and in the clear",
     "mobile", "planned", "needs an app package", "other.py"),
    ("7.18", "app_exposed_surfaces", "other",
     "Reads which parts of an app other apps may open.",
     "the app manifest", "none", 0, "read-only", "free",
     "parts reachable without opening the app",
     "mobile", "planned", "needs an app package", "other.py"),
    ("7.19", "prompt_injection_probe", "other",
     "Tries to talk an AI feature into ignoring its rules.",
     "HTTP requests", "POST", 30, "read-only", "free",
     "an AI that can be steered by a stranger",
     "ai", "ready", "needs an AI feature to test", "other.py"),
    ("7.20", "retrieval_isolation_probe", "other",
     "Asks an AI feature about another customer's data.",
     "HTTP requests", "POST", 20, "read-only", "free",
     "one customer's data read by another",
     "ai", "ready", "needs an AI feature to test", "other.py"),
)


def _build():
    cards = []
    for row in _ROWS:
        if len(row) != len(_FIELDS):
            raise ValueError(
                "card %r has %d values, expected %d"
                % (row[0], len(row), len(_FIELDS))
            )
        cards.append(dict(zip(_FIELDS, row)))
    return tuple(cards)


CARDS = _build()
BY_ID = {card["id"]: card for card in CARDS}
BY_NAME = {card["name"]: card for card in CARDS}


def all_cards():
    return CARDS


def by_id(tool_id):
    return BY_ID.get(tool_id)


def by_name(name):
    return BY_NAME.get(name)


def with_status(status):
    return [card for card in CARDS if card["status"] == status]


def in_layer(layer):
    return [card for card in CARDS if card["layer"] == layer]


def buildable_now():
    return with_status("working") + with_status("ready")


def blocked_why():
    return [card for card in CARDS
            if card["status"] in ("needs-gate", "planned")
            and card["gate_needed"]]


def counts():
    out = {status: 0 for status in _STATUSES}
    for card in CARDS:
        out[card["status"]] += 1
    return out


def cost_summary():
    total = len(CARDS)
    paid = len([c for c in CARDS if c["cost"] != "free"])
    return {"total": total, "free": total - paid, "paid": paid}


def _line(card):
    return "\n".join([
        "%-6s %s   [%s]" % (card["id"], card["name"], card["status"]),
        "    does        : %s" % card["what"],
        "    touches     : %s" % card["touches"],
        "    how         : %s, %s requests per host"
        % (card["methods"], card["requests_per_host"]),
        "    danger      : %s" % card["danger"],
        "    cost        : %s" % card["cost"],
        "    target      : %s" % card["target"],
        "    proves      : %s" % card["proves"],
        "    needs first : %s" % (card["gate_needed"] or "nothing"),
        "    lives in    : %s" % card["owner"],
    ])


def catalog_text():
    tally = counts()
    money = cost_summary()
    lines = []
    lines.append("=" * 70)
    lines.append("TEXATENET TOOL CATALOG")
    lines.append("=" * 70)
    lines.append("%d tools planned. %d already built and tested."
                 % (len(CARDS), tally["working"]))
    lines.append("")
    lines.append("  working       %d  code exists and is tested"
                 % tally["working"])
    lines.append("  ready         %d  buildable today with the Gate we have"
                 % tally["ready"])
    lines.append("  needs-gate    %d  one upgrade to the Gate first"
                 % tally["needs-gate"])
    lines.append("  planned       %d  needs a credential, a browser or money"
                 % tally["planned"])
    lines.append("")
    lines.append("%d of %d cost nothing. %d cost money per month."
                 % (money["free"], money["total"], money["paid"]))
    lines.append("")

    for layer in _LAYERS:
        cards = in_layer(layer)
        lines.append("-" * 70)
        lines.append("%s  (%d tools)" % (layer.upper(), len(cards)))
        lines.append("-" * 70)
        for card in cards:
            lines.append("")
            lines.append(_line(card))
        lines.append("")

    blocked = blocked_why()
    if blocked:
        lines.append("=" * 70)
        lines.append("WHAT IS BLOCKING THE REST")
        lines.append("=" * 70)
        reasons = {}
        for card in blocked:
            reasons.setdefault(card["gate_needed"], []).append(
                "%s %s" % (card["id"], card["name"]))
        for reason, names in sorted(reasons.items(),
                                    key=lambda item: -len(item[1])):
            lines.append("")
            lines.append("%d tools are waiting on: %s"
                         % (len(names), reason))
            for name in names:
                lines.append("    %s" % name)
        lines.append("")

    return "\n".join(lines)


def to_markdown():
    tally = counts()
    money = cost_summary()
    lines = []
    lines.append("# TexaTenet tool catalog")
    lines.append("")
    lines.append("Generated by `tools_catalog.py`. Do not edit by hand;")
    lines.append("edit the catalog and this file updates itself.")
    lines.append("")
    lines.append("**%d tools.** %d built and tested, %d ready to build, "
                 "%d waiting on a Gate upgrade, %d waiting on a credential "
                 "or money."
                 % (len(CARDS), tally["working"], tally["ready"],
                    tally["needs-gate"], tally["planned"]))
    lines.append("")
    lines.append("**%d of %d cost nothing.**"
                 % (money["free"], money["total"]))
    lines.append("")

    for layer in _LAYERS:
        lines.append("## %s" % layer.title())
        lines.append("")
        lines.append("| # | Tool | Does | Danger | Cost | Proves | Status | Needs first |")
        lines.append("|---|------|------|--------|------|--------|--------|-------------|")
        for card in in_layer(layer):
            lines.append("| %s | `%s` | %s | %s | %s | %s | %s | %s |" % (
                card["id"],
                card["name"],
                card["what"],
                card["danger"],
                card["cost"],
                card["proves"],
                card["status"],
                card["gate_needed"] or "nothing",
            ))
        lines.append("")

    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    print(catalog_text())
