//! PHP's security rules, batch 5 of SonarQube's PHP analyzer
//! ([ADR-0041](../../../../../docs/adr/0041-php-parity-5.md)): its hotspots
//! and vulnerabilities that read the file's own text. Calls, arguments and
//! values are read the way that analyzer reads them (`php_hotspots_read`):
//! an argument by its name or position, a variable through its only
//! assignment, a class through the file's `use` imports.
//!
//! One pass over the file finds every rule's issues; each rule reports its
//! own.

use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

use super::php_hotspots_read::{
    argument, argument_node, array_pairs, array_value, assigned, call_arguments, called_name,
    callee, concatenated, created_class, enclosing_class, function_name, is_array, is_call,
    is_false_value, is_literal, is_name, is_null_or_blank, is_number, is_object_call, is_string,
    is_string_with_value, is_subtype, is_true_value, name_of, operands, qualified, string_value,
    trim_quotes, unparenthesized, value_name,
};
use super::php_hotspots_text::{CLEARTEXT_PREFIXES, has_exception_host, parse_uri};
use super::php_regex::unique_value;
use super::prelude::*;
use super::{js_index, text_of};
use crate::lang::PHP;

/// Each rule's findings come from one pass over the file.
macro_rules! hotspot_filters {
    ($($name:ident => $key:literal),* $(,)?) => {
        $(
            fn $name(n: Node, src: &[u8]) -> Vec<Range<usize>> {
                reported(n, src, $key)
            }
        )*
    };
}

hotspot_filters! {
    dynamic_code => "S1523",
    predictable_salts => "S2053",
    hardcoded_passwords => "S2068",
    formatted_queries => "S2077",
    insecure_cookies => "S2092",
    empty_database_passwords => "S2115",
    pseudorandom_numbers => "S2245",
    permissive_modes => "S2612",
    external_entities => "S2755",
    script_readable_cookies => "S3330",
    weak_protocols => "S4423",
    short_keys => "S4426",
    anonymous_binds => "S4433",
    disabled_csrf => "S4502",
    debug_features => "S4507",
    weak_hashes => "S4790",
    unverified_certificates => "S4830",
    permissive_cors => "S5122",
    session_ids => "S5328",
    cleartext_protocols => "S5332",
    unverified_hostnames => "S5527",
    insecure_modes => "S5542",
    weak_ciphers => "S5547",
    unlimited_uploads => "S5693",
    granting_voters => "S5808",
    session_fixation => "S5876",
}

macro_rules! hotspot_rule {
    ($id:literal, $name:literal, $description:literal, $message:literal, $severity:ident,
     $effort:literal, $key:literal, $filter:ident, $bad:literal, $good:literal) => {
        Rule {
            id: $id,
            name: $name,
            description: $description,
            message: $message,
            category: Vulnerability,
            severity: $severity,
            effort_minutes: $effort,
            sonar: &[exact($key)],
            check: Check::Query {
                langs: PHP,
                query: "(program) @match",
                filter: Some(FindRanges($filter)),
            },
            example: Some(Example {
                lang: Lang::Php,
                bad: $bad,
                good: $good,
            }),
        }
    };
}

pub(super) static RULES: &[Rule] = &[
    hotspot_rule!(
        "php/eval",
        "Dynamically executing code is security-sensitive",
        "`eval` runs a string as code, so whatever builds the string can run anything on the server. Use a function, a callback, or a data format instead.",
        "Make sure that this dynamic injection or execution of code is safe.",
        Critical,
        30,
        "S1523",
        dynamic_code,
        "<?php\nfunction run($code) {\n    eval($code);\n}\n",
        "<?php\nfunction run($code) {\n    return json_decode($code, true);\n}\n"
    ),
    hotspot_rule!(
        "php/static-salt",
        "Password hashing should use an unpredictable salt",
        "A salt written in the code, or one the request supplies, is the same for every password, so precomputed tables crack them all. Let `password_hash` generate the salt.",
        "Use an unpredictable salt value.",
        Critical,
        30,
        "S2053",
        predictable_salts,
        "<?php\nfunction digest($password) {\n    return crypt($password, '$2y$07$usesomesillystring$');\n}\n",
        "<?php\nfunction digest($password) {\n    return password_hash($password, PASSWORD_DEFAULT);\n}\n"
    ),
    hotspot_rule!(
        "php/hardcoded-credentials",
        "Hard-coded passwords are security-sensitive",
        "A password in the source, in a variable named like one or in a URL or query string, is in every clone, build and log of the code, and can't be rotated without a release. Read it from the environment or a secret store.",
        "Review this potentially hard-coded credential.",
        Major,
        30,
        "S2068",
        hardcoded_passwords,
        "<?php\nfunction connect() {\n    $dbPassword = 'hunter2-prod';\n    return $dbPassword;\n}\n",
        "<?php\nfunction connect() {\n    $dbPassword = getenv('DB_PASSWORD');\n    return $dbPassword;\n}\n"
    ),
    hotspot_rule!(
        "php/sql-concatenation",
        "Formatting SQL queries is security-sensitive",
        "A query assembled with `.` or an interpolated string from a value that isn't a constant lets that value change the query. Use a prepared statement with placeholders.",
        "Make sure that formatting this SQL query is safe here.",
        Major,
        20,
        "S2077",
        formatted_queries,
        "<?php\nfunction find($db, $id) {\n    return mysqli_query($db, \"SELECT * FROM users WHERE id = '$id'\");\n}\n",
        "<?php\nfunction find($db, $id) {\n    $st = mysqli_prepare($db, 'SELECT * FROM users WHERE id = ?');\n    mysqli_stmt_bind_param($st, 's', $id);\n    return mysqli_stmt_execute($st);\n}\n"
    ),
    hotspot_rule!(
        "php/cookie-not-secure",
        "Creating cookies without the \"secure\" flag is security-sensitive",
        "Without `secure`, the browser also sends the cookie over plain HTTP, where anyone on the path can read it.",
        "Make sure creating this cookie without the \"secure\" flag is safe here.",
        Minor,
        5,
        "S2092",
        insecure_cookies,
        "<?php\nsetcookie('session', $id, 0, '/', '', false);\n",
        "<?php\nsetcookie('session', $id, 0, '/', '', true);\n"
    ),
    hotspot_rule!(
        "php/empty-db-password",
        "A secure password should be used when connecting to a database",
        "A database that accepts an empty password is open to anyone who can reach it.",
        "Add password protection to this database.",
        Blocker,
        45,
        "S2115",
        empty_database_passwords,
        "<?php\n$db = new mysqli('localhost', 'root', '');\n",
        "<?php\n$db = new mysqli('localhost', 'root', getenv('DB_PASSWORD'));\n"
    ),
    hotspot_rule!(
        "php/weak-random",
        "Using pseudorandom number generators (PRNGs) is security-sensitive",
        "`rand` and `mt_rand` are predictable, so a token, password or key built from them can be guessed. Use `random_bytes` or `random_int`.",
        "Make sure that using this pseudorandom number generator is safe here.",
        Major,
        10,
        "S2245",
        pseudorandom_numbers,
        "<?php\n$token = mt_rand();\n",
        "<?php\n$token = random_int(0, PHP_INT_MAX);\n"
    ),
    hotspot_rule!(
        "php/permissive-file-mode",
        "Setting loose POSIX file permissions is security-sensitive",
        "A mode that grants others any access, or a `umask` that doesn't take it all away, lets every user on the machine read, change or run the file.",
        "Make sure this permission is safe.",
        Major,
        5,
        "S2612",
        permissive_modes,
        "<?php\nchmod($path, 0777);\n",
        "<?php\nchmod($path, 0750);\n"
    ),
    hotspot_rule!(
        "php/xxe",
        "XML parsers should not be vulnerable to XXE attacks",
        "`LIBXML_NOENT` and its kin make the parser replace entities, including ones that read local files or call internal URLs from a document the client sent. Parse without them.",
        "Disable access to external entities in XML parsing.",
        Blocker,
        15,
        "S2755",
        external_entities,
        "<?php\n$doc = simplexml_load_string($xml, 'SimpleXMLElement', LIBXML_NOENT);\n",
        "<?php\n$doc = simplexml_load_string($xml, 'SimpleXMLElement', LIBXML_NONET);\n"
    ),
    hotspot_rule!(
        "php/cookie-not-httponly",
        "Creating cookies without the \"HttpOnly\" flag is security-sensitive",
        "Without `httponly`, the page's scripts can read the cookie, so one injected script can steal the session.",
        "Make sure creating this cookie without the \"httpOnly\" flag is safe here.",
        Minor,
        10,
        "S3330",
        script_readable_cookies,
        "<?php\nsetcookie('session', $id, 0, '/', '', true, false);\n",
        "<?php\nsetcookie('session', $id, 0, '/', '', true, true);\n"
    ),
    hotspot_rule!(
        "php/weak-tls-version",
        "Weak SSL/TLS protocols should not be used",
        "SSL and TLS 1.0 and 1.1 have known weaknesses. Ask for TLS 1.2 or later.",
        "Change this code to use a stronger protocol.",
        Critical,
        2,
        "S4423",
        weak_protocols,
        "<?php\ncurl_setopt($ch, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_1);\n",
        "<?php\ncurl_setopt($ch, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2);\n"
    ),
    hotspot_rule!(
        "php/weak-key-size",
        "Cryptographic keys should be robust",
        "An RSA key shorter than 2048 bits can be factored with today's hardware.",
        "Use a key length of at least 2048 bits.",
        Critical,
        2,
        "S4426",
        short_keys,
        "<?php\n$key = openssl_pkey_new(['private_key_bits' => 1024, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);\n",
        "<?php\n$key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);\n"
    ),
    hotspot_rule!(
        "php/ldap-anonymous-bind",
        "LDAP connections should be authenticated",
        "A bind without a user name or password is anonymous, so the directory answers anyone.",
        "Provide username and password to authenticate the connection.",
        Critical,
        2,
        "S4433",
        anonymous_binds,
        "<?php\nldap_bind($ldap);\n",
        "<?php\nldap_bind($ldap, $dn, $password);\n"
    ),
    hotspot_rule!(
        "php/csrf-disabled",
        "Disabling CSRF protections is security-sensitive",
        "Without its token check, a form or route accepts requests another site makes the user's browser send.",
        "Make sure disabling CSRF protection is safe here.",
        Critical,
        5,
        "S4502",
        disabled_csrf,
        "<?php\nclass F extends \\Symfony\\Component\\Form\\AbstractType {\n    public function configureOptions($resolver) {\n        $resolver->setDefaults(['csrf_protection' => false]);\n    }\n}\n",
        "<?php\nclass F extends \\Symfony\\Component\\Form\\AbstractType {\n    public function configureOptions($resolver) {\n        $resolver->setDefaults(['csrf_protection' => true]);\n    }\n}\n"
    ),
    hotspot_rule!(
        "php/debug-enabled",
        "Delivering code in production with debug features activated is security-sensitive",
        "Debug mode prints stack traces, queries and configuration to whoever triggers an error.",
        "Make sure this debug feature is deactivated before delivering the code in production.",
        Minor,
        1,
        "S4507",
        debug_features,
        "<?php\nConfigure::write('debug', 2);\n",
        "<?php\nConfigure::write('debug', 0);\n"
    ),
    hotspot_rule!(
        "php/weak-hash",
        "Using weak hashing algorithms is security-sensitive",
        "MD5, SHA-1 and their kin collide, so a signature, token or password hash built on them can be forged. Use SHA-256 or better, and `password_hash` for passwords.",
        "Make sure this weak hash algorithm is not used in a sensitive context here.",
        Critical,
        30,
        "S4790",
        weak_hashes,
        "<?php\nfunction digest($s) {\n    return md5($s);\n}\n",
        "<?php\nfunction digest($s) {\n    return hash('sha256', $s);\n}\n"
    ),
    hotspot_rule!(
        "php/tls-unverified",
        "Server certificates should be verified during SSL/TLS connections",
        "Turning off `CURLOPT_SSL_VERIFYPEER` accepts any certificate, so anyone on the path can read and change the traffic.",
        "Enable server certificate validation on this SSL/TLS connection.",
        Critical,
        5,
        "S4830",
        unverified_certificates,
        "<?php\ncurl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);\n",
        "<?php\ncurl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);\n"
    ),
    hotspot_rule!(
        "php/cors-any-origin",
        "Having a permissive Cross-Origin Resource Sharing policy is security-sensitive",
        "`Access-Control-Allow-Origin: *` lets every site's scripts read the response.",
        "Make sure this permissive CORS policy is safe here.",
        Major,
        5,
        "S5122",
        permissive_cors,
        "<?php\nheader('Access-Control-Allow-Origin: *');\n",
        "<?php\nheader('Access-Control-Allow-Origin: https://app.example.com');\n"
    ),
    hotspot_rule!(
        "php/session-id-from-input",
        "Session IDs should be generated by the server",
        "A session ID the client can choose lets an attacker fix it before the victim logs in.",
        "Make sure the session ID being set is cryptographically secure and is not user-supplied.",
        Major,
        5,
        "S5328",
        session_ids,
        "<?php\nsession_id($_GET['sid']);\n",
        "<?php\nsession_id(session_create_id());\n"
    ),
    hotspot_rule!(
        "php/cleartext-url",
        "Using clear-text protocols is security-sensitive",
        "HTTP, FTP, Telnet and the like send data, credentials included, unencrypted.",
        "Make sure that using this clear-text protocol is safe here.",
        Minor,
        5,
        "S5332",
        cleartext_protocols,
        "<?php\n$url = 'http://api.example.org.evil/v1';\n",
        "<?php\n$url = 'https://api.example.org.evil/v1';\n"
    ),
    hotspot_rule!(
        "php/tls-hostname-unverified",
        "Server hostnames should be verified during SSL/TLS connections",
        "Without hostname verification, any valid certificate is accepted for any site.",
        "Enable server hostname verification on this SSL/TLS connection.",
        Critical,
        5,
        "S5527",
        unverified_hostnames,
        "<?php\ncurl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 0);\n",
        "<?php\ncurl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);\n"
    ),
    hotspot_rule!(
        "php/insecure-cipher-mode",
        "Encryption algorithms should be used with secure mode and padding scheme",
        "ECB mode leaks the plaintext's structure, and RSA without OAEP padding is open to padding-oracle attacks.",
        "Use secure mode and padding scheme.",
        Critical,
        20,
        "S5542",
        insecure_modes,
        "<?php\n$c = openssl_encrypt($data, 'aes-256-ecb', $key);\n",
        "<?php\n$c = openssl_encrypt($data, 'aes-256-gcm', $key, 0, $iv, $tag);\n"
    ),
    hotspot_rule!(
        "php/weak-cipher",
        "Strong cipher algorithms should be used",
        "DES, 3DES, RC2, RC4 and Blowfish are broken or too short-keyed. Use AES.",
        "Use a strong cipher algorithm.",
        Critical,
        15,
        "S5547",
        weak_ciphers,
        "<?php\n$c = openssl_encrypt($data, 'des-ede3', $key, 0, $iv);\n",
        "<?php\n$c = openssl_encrypt($data, 'aes-256-gcm', $key, 0, $iv, $tag);\n"
    ),
    hotspot_rule!(
        "php/upload-size-unlimited",
        "Allowing requests with excessive content length is security-sensitive",
        "A file upload with no size limit, or one above 8 MB, lets a client fill the disk or tie up the server.",
        "Make sure the content length limit is safe here.",
        Major,
        5,
        "S5693",
        unlimited_uploads,
        "<?php\nuse Illuminate\\Http\\Request;\nfunction upload(Request $request) {\n    $request->validate(['photo' => 'file']);\n}\n",
        "<?php\nuse Illuminate\\Http\\Request;\nfunction upload(Request $request) {\n    $request->validate(['photo' => 'file|max:2000']);\n}\n"
    ),
    hotspot_rule!(
        "php/voter-always-grants",
        "Authorizations should be based on strong decisions",
        "A Symfony voter or Laravel gate that never denies grants everything it's asked about.",
        "Vote methods should return at least once a negative response.",
        Major,
        5,
        "S5808",
        granting_voters,
        "<?php\nuse Illuminate\\Support\\Facades\\Gate;\nGate::define('edit', function ($user) {\n    return true;\n});\n",
        "<?php\nuse Illuminate\\Support\\Facades\\Gate;\nGate::define('edit', function ($user) {\n    return $user->isAdmin();\n});\n"
    ),
    hotspot_rule!(
        "php/session-fixation-disabled",
        "A new session should be created during user authentication",
        "With `session_fixation_strategy: none`, the session ID from before login stays valid after it, so an attacker who planted it is logged in too.",
        "Create a new session during user authentication to prevent session fixation attacks.",
        Critical,
        5,
        "S5876",
        session_fixation,
        "<?php\n$container->loadFromExtension('security', ['session_fixation_strategy' => 'none']);\n",
        "<?php\n$container->loadFromExtension('security', ['session_fixation_strategy' => 'migrate']);\n"
    ),
];

// ------------------------------------------------------------ per file

struct Finding {
    rule: &'static str,
    at: Range<usize>,
}

fn reported(n: Node, src: &[u8], rule: &str) -> Vec<Range<usize>> {
    let findings = js_index::memo(src, ("php_hotspots", b""), || findings(n, src));
    findings
        .iter()
        .filter(|f| f.rule == rule)
        .map(|f| f.at.clone())
        .collect()
}

fn range(n: Node) -> Range<usize> {
    n.start_byte()..n.end_byte()
}

/// The findings of every rule, over the file.
fn findings(root: Node, src: &[u8]) -> Vec<Finding> {
    let path = js_index::file_path(src)
        .unwrap_or_default()
        .replace('\\', "/");
    let mut pass = Pass {
        root,
        src,
        file: path.rsplit('/').next().unwrap_or("").to_string(),
        path,
        out: Vec::new(),
        password_hash: false,
        salts: Vec::new(),
        mail_objects: Vec::new(),
        member_uses: Vec::new(),
        laravel_mails: Vec::new(),
        cors_done: false,
    };
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        pass.visit(n);
        let mut c = n.walk();
        let kids: Vec<Node> = n.named_children(&mut c).collect();
        stack.extend(kids.into_iter().rev());
    }
    pass.finish();
    pass.out
}

/// A mail transport SonarQube follows: what sets its host and encryption.
struct Mail<'t> {
    definition: Node<'t>,
    swift: bool,
    host: Option<Node<'t>>,
    encryption: Option<Node<'t>>,
    unknown: bool,
}

/// The pass over a file.
struct Pass<'t, 's> {
    root: Node<'t>,
    src: &'s [u8],
    path: String,
    file: String,
    out: Vec<Finding>,
    /// Whether the file calls `password_hash`, which makes its `'salt'`
    /// keys S2053's.
    password_hash: bool,
    salts: Vec<Range<usize>>,
    /// Swift and PHPMailer transports, and the method calls and property
    /// writes that may configure them.
    mail_objects: Vec<Node<'t>>,
    member_uses: Vec<Node<'t>>,
    laravel_mails: Vec<Mail<'t>>,
    cors_done: bool,
}

impl<'t> Pass<'t, '_> {
    fn at(&mut self, rule: &'static str, n: Node) {
        self.out.push(Finding { rule, at: range(n) });
    }

    fn text(&self, n: Node) -> &str {
        text_of(n, self.src)
    }

    fn visit(&mut self, n: Node<'t>) {
        match n.kind() {
            _ if is_call(n) => self.call(n),
            "string" | "encapsed_string" if is_string(n) => self.string(n),
            "assignment_expression" | "augmented_assignment_expression" => self.assignment(n),
            "property_element" | "const_element" | "static_variable_declaration" => {
                self.declaration(n);
            }
            "array_creation_expression" => self.salt_keys(n),
            "property_declaration" => self.csrf_exceptions(n),
            "method_declaration" => self.method(n),
            "return_statement" => self.return_statement(n),
            "member_access_expression" => self.member_uses.push(n),
            _ => {}
        }
    }

    fn call(&mut self, call: Node<'t>) {
        if let Some(name) = called_name(call, self.src) {
            self.named_call(call, &name);
        }
        if let Some(f) = function_name(call, self.src) {
            self.function_call(call, &f);
            self.csrf_call(call, &f);
        }
        match call.kind() {
            "object_creation_expression" => self.creation(call),
            "scoped_call_expression" => self.static_call(call),
            "member_call_expression" | "nullsafe_member_call_expression" => {
                self.member_uses.push(call);
                self.query_method(call);
                self.laravel_validation(call, None);
            }
            _ => {}
        }
    }

    /// The calls SonarQube matches by the name the call is written with
    /// (`getLowerCaseFunctionName`).
    fn named_call(&mut self, call: Node<'t>, name: &str) {
        match name {
            "eval" if is_name(callee(call)) => self.at("S1523", callee(call)),
            "rand" | "mt_rand" if is_name(callee(call)) => self.at("S2245", call),
            "ldap_bind" if is_name(callee(call)) => self.anonymous_bind(call),
            "session_id" => self.session_id(call),
            "curl_setopt" => self.curl_setopt(call),
            "hash_pbkdf2" => {
                self.salt_argument(call, 2);
                self.weak_algorithm(call, "algo", WEAK_HASHES);
            }
            "crypt" => self.crypt(call),
            "password_hash" => self.password_hash = true,
            "setcookie" | "setrawcookie" => {
                self.cookie_secure(call, 5);
                self.cookie_httponly(call);
            }
            "session_set_cookie_params" => self.cookie_secure(call, 3),
            "mysqli" | "mysqli_connect" | "pdo" => self.empty_password(call, "passwd", 2),
            "oci_connect" => self.empty_password(call, "password", 1),
            "sqlsrv_connect" => self.sqlsrv_connect(call),
            "pg_connect" => self.pg_connect(call),
            _ => self.named_crypto_call(call, name),
        }
    }

    fn named_crypto_call(&mut self, call: Node<'t>, name: &str) {
        match name {
            "md5" | "sha1" => {
                if !self.hash_is_excused(call) {
                    self.at("S4790", callee(call));
                }
            }
            "hash" => {
                if !self.hash_is_excused(call) {
                    self.weak_algorithm(call, "algo", WEAK_HASHES);
                }
            }
            "hash_init" => self.weak_algorithm(call, "algo", WEAK_HASHES),
            "mhash" => self.weak_algorithm(call, "hash", WEAK_MHASHES),
            "mcrypt_encrypt" => {
                self.verify(call, "S5547", ("cipher", 0), WEAK_MCRYPT_CIPHERS, true);
                self.verify(call, "S5542", ("mode", 3), &["ecb"], true);
            }
            "openssl_encrypt" => {
                self.verify(call, "S5547", ("method", 1), WEAK_OPENSSL_CIPHERS, true);
                self.verify(call, "S5542", ("method", 1), ECB_CIPHERS, true);
            }
            "openssl_public_encrypt" => self.public_encrypt(call),
            "stream_context_create" => self.stream_context(call),
            "stream_socket_enable_crypto" => {
                if let Some(t) = argument(call, "crypto_type", 2, self.src) {
                    self.weak_protocols(assigned(t, self.src), SOCKET_WEAK_PROTOCOLS);
                }
            }
            _ => self.named_config_call(call, name),
        }
    }

    fn named_config_call(&mut self, call: Node<'t>, name: &str) {
        match name {
            "configure::config" => self.cake_debug(call, "name", "engine"),
            "configure::write" => self.cake_debug(call, "config", "value"),
            "define" if is_name(callee(call)) => self.wordpress_config(call),
            "ftp_connect" => self.at("S5332", callee(call)),
            "header" if call.kind() == "function_call_expression" => self.cors_header(call),
            "validator" if call.kind() == "function_call_expression" => {
                self.laravel_validation(call, Some(name));
            }
            _ => self.query_function(call, name),
        }
    }

    /// The calls SonarQube matches by the function's own name, whatever
    /// calls it (`TreeUtils.functionName`).
    fn function_call(&mut self, call: Node<'t>, f: &str) {
        match f {
            "chmod" => self.chmod(call),
            "umask" if !is_object_call(call) => self.umask(call),
            "simplexml_load_string"
                if call.kind() == "function_call_expression" && is_name(callee(call)) =>
            {
                self.xml_options(call, 2);
            }
            "load" | "loadxml" if is_object_call(call) => self.xml_options(call, 1),
            "setparserproperty" if is_object_call(call) => self.parser_property(call),
            "build" if call.kind() == "scoped_call_expression" => self.cake_xml(call),
            "openssl_pkey_new" => self.key_size(call),
            "loadfromextension" => self.fixation_strategy(call, "extension", "values"),
            "extension" => self.fixation_strategy(call, "namespace", "config"),
            "prependextensionconfig" => self.fixation_strategy(call, "name", "config"),
            "set" | "header" if is_object_call(call) => self.cors_set(call),
            _ => {}
        }
    }

    fn creation(&mut self, new: Node<'t>) {
        let Some(class) = created_class(new) else {
            return;
        };
        match qualified(class, self.root, self.src).as_str() {
            "symfony\\component\\httpfoundation\\cookie" => self.symfony_cookie(new),
            "symfony\\component\\httpfoundation\\response" | "illuminate\\http\\response" => {
                self.cors_response(new);
            }
            "swift_smtptransport" | "phpmailer\\phpmailer\\phpmailer" => {
                self.mail_objects.push(new);
            }
            "symfony\\component\\validator\\constraints\\file" => self.file_constraint(new),
            _ => {}
        }
    }

    fn static_call(&mut self, call: Node<'t>) {
        let (Some(scope), Some(method)) = (
            call.child_by_field_name("scope"),
            call.child_by_field_name("name"),
        ) else {
            return;
        };
        if !is_name(scope) {
            return;
        }
        let class = qualified(scope, self.root, self.src);
        let method = self.text(method).to_string();
        match (class.as_str(), method.as_str()) {
            ("symfony\\component\\httpfoundation\\cookie", "create") => self.symfony_cookie(call),
            ("illuminate\\support\\facades\\gate", "define") => self.gate(call, 1),
            ("illuminate\\support\\facades\\gate", "before" | "after") => self.gate(call, 0),
            _ => {}
        }
        let full = format!("{class}::{}", method.to_lowercase());
        self.laravel_validation(call, Some(&full));
    }
}

// ------------------------------------------------------------ values

const SUPERGLOBALS: &[&str] = &[
    "$GLOBALS",
    "$_SERVER",
    "$_GET",
    "$_POST",
    "$_FILES",
    "$_COOKIE",
    "$_SESSION",
    "$_REQUEST",
    "$_ENV",
];

const WEAK_HASHES: &[&str] = &[
    "md2",
    "md4",
    "md5",
    "sha1",
    "sha224",
    "ripemd128",
    "ripemd160",
    "haval160,3",
    "haval192,3",
    "haval224,3",
];

const WEAK_MHASHES: &[&str] = &[
    "mhash_md2",
    "mhash_md4",
    "mhash_md5",
    "mhash_ripemd128",
    "mhash_sha1",
    "mhash_sha192",
    "mhash_sha224",
    "mhash_haval128",
    "mhash_haval160",
    "mhash_haval192",
    "mhash_haval224",
];

const WEAK_MCRYPT_CIPHERS: &[&str] = &[
    "mcrypt_des",
    "mcrypt_des_compat",
    "mcrypt_tripledes",
    "mcrypt_3des",
    "mcrypt_blowfish",
    "mcrypt_rc2",
    "mcrypt_rc4",
];

const WEAK_OPENSSL_CIPHERS: &[&str] = &[
    "bf-cbc",
    "bf-cfb",
    "bf-ecb",
    "bf-ofb",
    "des-cbc",
    "des-cfb",
    "des-cfb1",
    "des-cfb8",
    "des-ecb",
    "des-ede",
    "des-ede3",
    "des-ede3-cbc",
    "des-ede3-cfb",
    "des-ede3-cfb1",
    "des-ede3-cfb8",
    "des-ede3-ofb",
    "des-ede-cbc",
    "des-ede-cfb",
    "des-ede-ofb",
    "des-ofb",
    "desx-cbc",
    "rc2-40-cbc",
    "rc2-64-cbc",
    "rc2-cbc",
    "rc2-cfb",
    "rc2-ecb",
    "rc2-ofb",
    "rc4",
    "rc4-40",
    "rc4-hmac-md5",
];

const ECB_CIPHERS: &[&str] = &[
    "aes-128-ecb",
    "aes-192-ecb",
    "aes-256-ecb",
    "aria-128-ecb",
    "aria-192-ecb",
    "aria-256-ecb",
    "bf-ecb",
    "camellia-128-ecb",
    "camellia-192-ecb",
    "camellia-256-ecb",
    "cast5-ecb",
    "des-ecb",
    "rc2-ecb",
    "seed-ecb",
    "sm4-ecb",
];

const CONTEXT_WEAK_PROTOCOLS: &[&str] = &[
    "STREAM_CRYPTO_METHOD_ANY_CLIENT",
    "STREAM_CRYPTO_METHOD_ANY_SERVER",
    "STREAM_CRYPTO_METHOD_TLSv1_0_CLIENT",
    "STREAM_CRYPTO_METHOD_TLSv1_0_SERVER",
    "STREAM_CRYPTO_METHOD_TLSv1_1_CLIENT",
    "STREAM_CRYPTO_METHOD_TLSv1_1_SERVER",
];

const SOCKET_WEAK_PROTOCOLS: &[&str] = &[
    "STREAM_CRYPTO_METHOD_SSLv2_CLIENT",
    "STREAM_CRYPTO_METHOD_SSLv3_CLIENT",
    "STREAM_CRYPTO_METHOD_SSLv23_CLIENT",
    "STREAM_CRYPTO_METHOD_ANY_CLIENT",
    "STREAM_CRYPTO_METHOD_TLS_CLIENT",
    "STREAM_CRYPTO_METHOD_TLSv1_0_CLIENT",
    "STREAM_CRYPTO_METHOD_TLSv1_1_CLIENT",
    "STREAM_CRYPTO_METHOD_SSLv2_SERVER",
    "STREAM_CRYPTO_METHOD_SSLv3_SERVER",
    "STREAM_CRYPTO_METHOD_SSLv23_SERVER",
    "STREAM_CRYPTO_METHOD_ANY_SERVER",
    "STREAM_CRYPTO_METHOD_TLS_SERVER",
    "STREAM_CRYPTO_METHOD_TLSv1_0_SERVER",
    "STREAM_CRYPTO_METHOD_TLSv1_1_SERVER",
];

const CURL_WEAK_PROTOCOLS: &[&str] = &[
    "CURL_SSLVERSION_TLSv1",
    "CURL_SSLVERSION_SSLv2",
    "CURL_SSLVERSION_SSLv3",
    "CURL_SSLVERSION_TLSv1_0",
    "CURL_SSLVERSION_TLSv1_1",
];

/// A name's last part: `CURLOPT_SSLVERSION` of `\CURLOPT_SSLVERSION`.
fn last_segment<'s>(n: Node, src: &'s [u8]) -> Option<&'s str> {
    is_name(n).then(|| {
        let text = text_of(n, src);
        text.rsplit('\\').next().unwrap_or(text)
    })
}

/// A value matcher: whether the value's name, unquoted and in lower case,
/// is one of `values`; none when the value has no name.
fn matches_values(n: Node, src: &[u8], values: &[&str]) -> Option<bool> {
    let name = value_name(assigned(n, src), src)?;
    Some(values.contains(&trim_quotes(&name).to_lowercase().as_str()))
}

impl<'t> Pass<'t, '_> {
    /// A verifier on an argument (`ArgumentVerifierValueContainment`):
    /// reports the argument when its value's name is one of `values`, or
    /// isn't when `on_match` is false.
    fn verify(
        &mut self,
        call: Node,
        rule: &'static str,
        (name, position): (&str, usize),
        values: &[&str],
        on_match: bool,
    ) -> Option<bool> {
        let value = argument(call, name, position, self.src)?;
        let matched = matches_values(value, self.src, values);
        if matched == Some(on_match) {
            self.at(rule, value);
        }
        Some(matched.unwrap_or(false))
    }

    fn weak_algorithm(&mut self, call: Node, name: &str, values: &[&str]) {
        self.verify(call, "S4790", (name, 0), values, true);
    }

    fn anonymous_bind(&mut self, call: Node) {
        let empty = |name, position| {
            argument(call, name, position, self.src)
                .is_none_or(|v| is_null_or_blank(assigned(v, self.src), self.src))
        };
        if empty("bind_rdn", 1) || empty("bind_password", 2) {
            self.at("S4433", call);
        }
    }

    fn session_id(&mut self, call: Node) {
        let Some(first) = call_arguments(call).first().copied() else {
            return;
        };
        let generated = super::php_hotspots_read::argument_value(first).is_some_and(|v| {
            is_call(v)
                && v.kind() != "object_creation_expression"
                && called_name(v, self.src).as_deref() == Some("session_create_id")
        });
        if !generated {
            self.at("S5328", call);
        }
    }

    fn curl_setopt(&mut self, call: Node) {
        let Some(option) = argument(call, "option", 1, self.src) else {
            return;
        };
        let src = self.src;
        if matches_values(option, src, &["curlopt_ssl_verifypeer"]) == Some(true) {
            self.verify(call, "S4830", ("value", 2), &["false", "0"], true);
        }
        if matches_values(option, src, &["curlopt_ssl_verifyhost"]) == Some(true) {
            self.verify(call, "S5527", ("value", 2), &["1", "2", "true"], false);
        }
        if last_segment(option, src) == Some("CURLOPT_SSLVERSION")
            && let Some(value) = argument(call, "value", 2, src)
        {
            let value = assigned(value, src);
            if last_segment(value, src).is_some_and(|v| CURL_WEAK_PROTOCOLS.contains(&v)) {
                self.at("S4423", value);
            }
        }
    }

    // ------------------------------------------------------- salts

    fn predictable(&self, n: Node, depth: usize) -> bool {
        match n.kind() {
            _ if is_string(n) => true,
            "subscript_expression" => n.named_child(0).is_some_and(|a| {
                a.kind() == "variable_name" && SUPERGLOBALS.contains(&self.text(a))
            }),
            "variable_name" if depth < 10 => {
                unique_value(n, self.src).is_some_and(|v| self.predictable(v, depth + 1))
            }
            _ => false,
        }
    }

    fn salt_argument(&mut self, call: Node, position: usize) {
        if let Some(salt) = argument(call, "salt", position, self.src)
            && self.predictable(salt, 0)
        {
            self.at("S2053", salt);
        }
    }

    fn crypt(&mut self, call: Node) {
        if argument_node(call, "salt", 1, self.src).is_none() {
            self.at("S2053", call);
        } else {
            self.salt_argument(call, 1);
        }
    }

    /// The `'salt'` keys of `[...]` arrays.
    fn salt_keys(&mut self, array: Node) {
        if !self.text(array).starts_with('[') {
            return;
        }
        for (key, _) in array_pairs(array) {
            if let Some(key) = key
                && string_value(key, self.src) == Some("salt")
            {
                self.salts.push(range(key));
            }
        }
    }

    // ----------------------------------------------------- cookies

    fn cookie_secure(&mut self, call: Node, position: usize) {
        match argument(call, "secure", position, self.src) {
            Some(secure) if is_false_value(secure, self.src) => self.at("S2092", callee(call)),
            None if call_arguments(call).len() != 3 => self.at("S2092", callee(call)),
            _ => {}
        }
    }

    fn cookie_httponly(&mut self, call: Node) {
        if let Some(httponly) = argument(call, "httponly", 6, self.src) {
            if is_false_value(httponly, self.src) {
                self.at("S3330", callee(call));
            }
            return;
        }
        if call_arguments(call).len() == 3 {
            return;
        }
        let hardcoded =
            argument(call, "value", 1, self.src).is_none_or(|v| v.kind() == "null" || is_string(v));
        if !hardcoded {
            self.at("S3330", callee(call));
        }
    }

    fn symfony_cookie(&mut self, call: Node) {
        if argument(call, "httpOnly", 6, self.src).is_some_and(|v| is_false_value(v, self.src)) {
            self.at("S3330", callee(call));
        }
    }

    // --------------------------------------------------- passwords

    fn is_empty_password(&self, n: Node) -> bool {
        let empty = |n: Node| is_string(n) && self.text(n).len() == 2;
        empty(n) || (n.kind() == "variable_name" && unique_value(n, self.src).is_some_and(empty))
    }

    fn empty_password(&mut self, call: Node, name: &str, position: usize) {
        if let Some(password) = argument(call, name, position, self.src)
            && self.is_empty_password(password)
        {
            self.at("S2115", password);
        }
    }

    fn sqlsrv_connect(&mut self, call: Node) {
        let mut info = argument(call, "connectionInfo", 1, self.src);
        for _ in 0..10 {
            match info {
                Some(i) if is_array(i) => {
                    let password = array_pairs(i)
                        .into_iter()
                        .find(|(k, _)| k.is_some_and(|k| string_value(k, self.src) == Some("PWD")));
                    if let Some((_, password)) = password
                        && self.is_empty_password(password)
                    {
                        self.at("S2115", password);
                    }
                    return;
                }
                Some(i) if i.kind() == "variable_name" => info = unique_value(i, self.src),
                _ => return,
            }
        }
    }

    fn pg_connect(&mut self, call: Node) {
        static EMPTY: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"^.*password\s*=\s*''.*$").expect("valid pattern"));
        static MISSING: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"^.*password\s*=\s*$").expect("valid pattern"));
        let Some(connection) = argument(call, "connection_string", 0, self.src) else {
            return;
        };
        let connection = assigned(connection, self.src);
        let parts = concatenated(connection, self.src);
        let matching =
            |n: &Node, p: &Regex| string_value(*n, self.src).is_some_and(|v| p.is_match(v));
        if parts.iter().any(|p| matching(p, &EMPTY))
            || parts.last().is_some_and(|p| matching(p, &MISSING))
        {
            self.at("S2115", connection);
        }
    }

    // ------------------------------------------------------ hashes

    /// A hash that `substr()` shortens, or that WordPress caches by.
    fn hash_is_excused(&self, call: Node) -> bool {
        let first_argument_of = |argument: Node, names: &dyn Fn(&str) -> Option<&'static str>| {
            let Some(outer) = argument.parent().and_then(|a| a.parent()) else {
                return false;
            };
            let Some(key) = called_name(outer, self.src).as_deref().and_then(names) else {
                return false;
            };
            argument_node(outer, key, 0, self.src).is_some_and(|a| a.id() == argument.id())
        };
        let substr = |name: &str| matches!(name, "substr" | "mb_substr").then_some("string");
        if let Some(parent) = call.parent()
            && parent.kind() == "argument"
            && call_arguments_first(parent).is_some_and(|f| f.id() == parent.id())
            && first_argument_of(parent, &substr)
        {
            return true;
        }
        let mut n = call;
        while let Some(p) = n.parent().filter(|p| operands(*p, ".", self.src).is_some()) {
            n = p;
        }
        n.parent()
            .filter(|p| p.kind() == "argument")
            .is_some_and(|a| first_argument_of(a, &wordpress_cache_key))
    }

    fn public_encrypt(&mut self, call: Node) {
        if call_arguments(call).len() <= 3 {
            self.at("S5542", call);
        } else {
            self.verify(
                call,
                "S5542",
                ("padding", 3),
                &["openssl_pkcs1_oaep_padding"],
                false,
            );
        }
    }

    fn key_size(&mut self, call: Node) {
        let mut config = argument(call, "options", 0, self.src);
        let mut size = None;
        for _ in 0..10 {
            match config {
                Some(c) if is_array(c) && self.is_rsa(c) => {
                    size = array_value(c, "private_key_bits", self.src);
                    break;
                }
                Some(c) if c.kind() == "variable_name" => config = unique_value(c, self.src),
                _ => break,
            }
        }
        if let Some(size) = size
            && self.shorter_than_2048(size, 0)
        {
            self.at("S4426", size);
        }
    }

    fn is_rsa(&self, config: Node) -> bool {
        array_value(config, "private_key_type", self.src)
            .is_some_and(|t| last_segment(t, self.src) == Some("OPENSSL_KEYTYPE_RSA"))
    }

    fn shorter_than_2048(&self, n: Node, depth: usize) -> bool {
        match n.kind() {
            "integer" => integer_value(self.text(n)).is_some_and(|v| v < 2048),
            "variable_name" if depth < 10 => {
                unique_value(n, self.src).is_some_and(|v| self.shorter_than_2048(v, depth + 1))
            }
            _ => false,
        }
    }
}

/// The argument a call's first one is, by node.
fn call_arguments_first(argument: Node) -> Option<Node> {
    let list = argument.parent()?;
    let mut c = list.walk();
    list.named_children(&mut c).find(|a| a.kind() == "argument")
}

/// The parameter WordPress's cache functions take their key in.
fn wordpress_cache_key(name: &str) -> Option<&'static str> {
    match name {
        "wp_cache_get" | "wp_cache_set" | "wp_cache_add" | "wp_cache_delete"
        | "wp_cache_replace" | "wp_cache_incr" | "wp_cache_decr" => Some("key"),
        "get_transient" | "set_transient" | "delete_transient" => Some("transient"),
        _ => None,
    }
}

/// An integer literal's value: decimal, `0x`, `0b`, octal, with `_`.
fn integer_value(text: &str) -> Option<i64> {
    let t = text.replace('_', "").to_ascii_lowercase();
    if let Some(hex) = t.strip_prefix("0x") {
        i64::from_str_radix(hex, 16).ok()
    } else if let Some(bin) = t.strip_prefix("0b") {
        i64::from_str_radix(bin, 2).ok()
    } else if let Some(oct) = t.strip_prefix("0o") {
        i64::from_str_radix(oct, 8).ok()
    } else if t.len() > 1 && t.starts_with('0') {
        i64::from_str_radix(&t[1..], 8).ok()
    } else {
        t.parse().ok()
    }
}

// ------------------------------------------------------------- TLS

impl<'t> Pass<'t, '_> {
    /// The protocols of an `|` of constants, each reported when weak.
    fn weak_protocols(&mut self, n: Node, weak: &[&str]) -> bool {
        let mut protocols = Vec::new();
        let mut left = n;
        while let Some((l, r)) = operands(left, "|", self.src) {
            protocols.push(r);
            left = l;
        }
        protocols.push(left);
        let mut found = false;
        for p in protocols {
            if last_segment(p, self.src).is_some_and(|name| weak.contains(&name)) {
                self.at("S4423", p);
                found = true;
            }
        }
        found
    }

    /// A key of an array, whatever its case, resolved through a variable.
    fn property(&self, array: Node<'t>, key: &str) -> Option<Node<'t>> {
        array_pairs(array)
            .into_iter()
            .find(|(k, _)| k.is_some_and(|k| is_string_with_value(k, self.src, key)))
            .map(|(_, v)| assigned(v, self.src))
    }

    fn stream_context(&mut self, call: Node<'t>) {
        let Some(options) = argument(call, "options", 0, self.src) else {
            return;
        };
        if options.kind() == "variable_name" && self.ssl_written(options) {
            return;
        }
        let config = assigned(options, self.src);
        if !is_array(config) {
            return;
        }
        if let Some(ssl) = self.property(config, "ssl")
            && is_array(ssl)
            && let Some(method) = self.property(ssl, "crypto_method")
        {
            self.weak_protocols(method, CONTEXT_WEAK_PROTOCOLS);
        }
    }

    /// `$options['ssl'] = [...]` or `$options['ssl']['crypto_method'] = ...`
    /// in the block, with a weak protocol: reported, and true.
    fn ssl_written(&mut self, options: Node<'t>) -> bool {
        let Some(block) = std::iter::successors(options.parent(), Node::parent)
            .find(|p| p.kind() == "compound_statement")
        else {
            return false;
        };
        let name = self.text(options).to_string();
        let mut writes = Vec::new();
        let mut stack = vec![block];
        while let Some(n) = stack.pop() {
            if n.kind() == "assignment_expression"
                && let (Some(left), Some(right)) = (
                    n.child_by_field_name("left"),
                    n.child_by_field_name("right"),
                )
                && let Some(depth) = self.ssl_target(left, &name)
            {
                writes.push((n.start_byte(), depth, right));
            }
            let mut c = n.walk();
            stack.extend(n.named_children(&mut c));
        }
        writes.sort_by_key(|w| w.0);
        if let Some(&(_, _, value)) = writes.iter().find(|w| w.1 == 1 && is_array(w.2)) {
            return self
                .property(value, "crypto_method")
                .is_some_and(|m| self.weak_protocols(m, CONTEXT_WEAK_PROTOCOLS));
        }
        writes
            .iter()
            .find(|w| w.1 == 2)
            .is_some_and(|&(_, _, value)| self.weak_protocols(value, CONTEXT_WEAK_PROTOCOLS))
    }

    /// 1 for `$name['ssl']`, 2 for `$name['ssl']['crypto_method']`.
    fn ssl_target(&self, left: Node, name: &str) -> Option<usize> {
        fn index(n: Node) -> Option<Node> {
            n.named_child(1).filter(|i| is_string(*i))
        }
        fn object(n: Node) -> Option<Node> {
            n.named_child(0)
        }
        let ssl_of = |n: Node| {
            n.kind() == "subscript_expression"
                && object(n).is_some_and(|o| o.kind() == "variable_name" && self.text(o) == name)
                && index(n).is_some_and(|i| is_string_with_value(i, self.src, "ssl"))
        };
        if ssl_of(left) {
            return Some(1);
        }
        (left.kind() == "subscript_expression"
            && object(left).is_some_and(ssl_of)
            && index(left).is_some_and(|i| is_string_with_value(i, self.src, "crypto_method")))
        .then_some(2)
    }
}

// ------------------------------------------------------- file modes

/// An argument's value as a mode: a decimal or octal literal, quoted or
/// not, through a variable assigned once.
fn mode_value(value: Option<Node>, default: i64, src: &[u8]) -> i64 {
    static QUOTED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"^"[0-9]*"$"#).expect("valid"));
    static OCTAL: LazyLock<Regex> = LazyLock::new(|| Regex::new("^0[0-7]*$").expect("valid"));
    let Some(value) = value.map(|v| assigned(v, src)) else {
        return default;
    };
    if !(is_string(value) || is_number(value)) {
        return default;
    }
    let text = text_of(value, src);
    if QUOTED.is_match(text) {
        trim_quotes(text).parse().unwrap_or(default)
    } else if OCTAL.is_match(text) {
        i64::from_str_radix(text, 8).unwrap_or(default)
    } else {
        text.parse::<i32>().map_or(default, i64::from)
    }
}

impl Pass<'_, '_> {
    fn chmod(&mut self, call: Node) {
        let src = self.src;
        let loose = if is_object_call(call) {
            let mode = mode_value(argument(call, "mode", 1, src), 0, src);
            let umask = mode_value(argument(call, "umask", 2, src), 0, src);
            (mode & !umask) % 8 != 0
        } else {
            mode_value(argument(call, "permissions", 1, src), 0, src) % 8 != 0
        };
        if loose {
            self.at("S2612", call);
        }
    }

    fn umask(&mut self, call: Node) {
        if mode_value(argument(call, "mask", 0, self.src), 7, self.src) % 8 != 7 {
            self.at("S2612", call);
        }
    }
}

// ------------------------------------------------------------- XML

impl<'t> Pass<'t, '_> {
    fn xml_options(&mut self, call: Node<'t>, position: usize) {
        if let Some(options) = argument_node(call, "options", position, self.src)
            && let Some(value) = super::php_hotspots_read::argument_value(options)
        {
            self.noent(value, options, 0);
        }
    }

    fn noent(&mut self, value: Node, report: Node, depth: usize) {
        if depth > 10 {
            return;
        }
        let value = unparenthesized(value);
        if last_segment(value, self.src) == Some("LIBXML_NOENT") {
            self.at("S2755", report);
        } else if let Some((l, r)) = operands(value, "|", self.src) {
            self.noent(l, report, depth + 1);
            self.noent(r, report, depth + 1);
        } else if value.kind() == "variable_name"
            && let Some(v) = unique_value(value, self.src)
        {
            self.noent(v, report, depth + 1);
        }
    }

    fn parser_property(&mut self, call: Node) {
        let property = argument(call, "property", 0, self.src)
            .and_then(|p| name_of(p, self.src))
            .is_some_and(|p| p.eq_ignore_ascii_case("XMLReader::SUBST_ENTITIES"));
        if property
            && argument(call, "value", 1, self.src).is_some_and(|v| is_true_value(v, self.src))
        {
            self.at("S2755", call);
        }
    }

    fn cake_xml(&mut self, call: Node) {
        let Some(scope) = call.child_by_field_name("scope").filter(|s| is_name(*s)) else {
            return;
        };
        if !self.is_cake_xml(scope) {
            return;
        }
        let Some(options) = argument_node(call, "options", 1, self.src) else {
            return;
        };
        if self.loads_entities(options) {
            self.at("S2755", options);
        }
    }

    /// `Cake\Utility\Xml`, imported or written in full.
    fn is_cake_xml(&self, scope: Node) -> bool {
        const XML: &str = "cake\\utility\\xml";
        let class = qualified(scope, self.root, self.src);
        let written = self.text(scope).to_lowercase();
        class == XML || written == XML && class.ends_with(&format!("\\{XML}"))
    }

    /// Whether the options array sets `loadEntities` to anything but false.
    fn loads_entities(&self, options: Node) -> bool {
        let mut value = super::php_hotspots_read::argument_value(options);
        for _ in 0..10 {
            match value {
                Some(v) if v.kind() == "variable_name" => value = unique_value(v, self.src),
                Some(v) if is_array(v) => {
                    return array_value(v, "loadEntities", self.src).is_some_and(|load| {
                        !is_false_value(self.through_variables(load), self.src)
                    });
                }
                _ => return false,
            }
        }
        false
    }

    /// A value, followed through up to ten variables' assignments.
    fn through_variables<'n>(&self, mut value: Node<'n>) -> Node<'n> {
        for _ in 0..10 {
            if value.kind() != "variable_name" {
                break;
            }
            value = assigned(value, self.src);
        }
        value
    }
}

// ------------------------------------------------------- frameworks

impl<'t> Pass<'t, '_> {
    fn in_class(&self, n: Node, types: &[&str]) -> bool {
        enclosing_class(n).is_some_and(|c| is_subtype(c, types, self.root, self.src))
    }

    fn fixation_strategy(&mut self, call: Node, first: &str, second: &str) {
        let security = argument(call, first, 0, self.src)
            .is_some_and(|a| is_string_with_value(a, self.src, "security"));
        let sensitive = argument(call, second, 1, self.src)
            .map(|v| assigned(v, self.src))
            .filter(|v| is_array(*v))
            .is_some_and(|v| {
                array_pairs(v).into_iter().any(|(k, v)| {
                    k.is_some_and(|k| {
                        is_string_with_value(k, self.src, "session_fixation_strategy")
                    }) && is_string_with_value(v, self.src, "none")
                })
            });
        if security && sensitive {
            self.at("S5876", call);
        }
    }

    fn csrf_call(&mut self, call: Node, f: &str) {
        const CONTROLLERS: &[&str] = &[
            "symfony\\bundle\\frameworkbundle\\controller\\abstractcontroller",
            "symfony\\bundle\\frameworkbundle\\controller\\controller",
        ];
        if f == "createform" && self.in_class(call, CONTROLLERS) {
            self.csrf_options(argument(call, "options", 2, self.src));
        } else if f == "setdefaults"
            && self.in_class(call, &["symfony\\component\\form\\abstracttype"])
        {
            self.csrf_options(argument(call, "defaults", 0, self.src));
        } else if self.path.contains("config/packages") {
            if f == "set"
                && argument(call, "name", 0, self.src).is_some_and(|n| {
                    is_string_with_value(assigned(n, self.src), self.src, "csrf_protection")
                })
                && let Some(value) = argument(call, "value", 1, self.src)
            {
                self.csrf_value(value);
            } else if f == "extension" {
                self.csrf_extension(call);
            }
        } else if matches!(f, "prependextensionconfig" | "loadfromextension") {
            self.csrf_extension(call);
        }
    }

    fn csrf_extension(&mut self, call: Node) {
        if argument(call, "extension", 0, self.src)
            .is_some_and(|e| is_string_with_value(assigned(e, self.src), self.src, "framework"))
        {
            self.csrf_options(argument(call, "values", 1, self.src));
        }
    }

    fn csrf_options(&mut self, options: Option<Node>) {
        if let Some(options) = options.filter(|o| is_array(*o))
            && let Some(value) = array_value(options, "csrf_protection", self.src)
        {
            self.csrf_value(value);
        }
    }

    fn csrf_value(&mut self, value: Node) {
        let resolved = assigned(value, self.src);
        if resolved.kind() != "null" && is_false_value(resolved, self.src) {
            self.at("S4502", value.parent().unwrap_or(value));
        }
    }

    /// Laravel's `VerifyCsrfToken::$except` listing routes.
    fn csrf_exceptions(&mut self, declaration: Node) {
        let mut c = declaration.walk();
        let excepts = declaration.named_children(&mut c).any(|p| {
            p.kind() == "property_element"
                && p.child_by_field_name("name")
                    .is_some_and(|n| self.text(n) == "$except")
                && p.child_by_field_name("default_value").is_some_and(|v| {
                    is_array(v)
                        && array_pairs(v)
                            .into_iter()
                            .any(|(_, v)| string_value(v, self.src) != Some(""))
                })
        });
        if excepts
            && self.in_class(
                declaration,
                &["illuminate\\foundation\\http\\middleware\\verifycsrftoken"],
            )
        {
            self.at("S4502", declaration);
        }
    }

    fn cake_debug(&mut self, call: Node, first: &str, second: &str) {
        let (Some(name), Some(value)) = (
            argument(call, first, 0, self.src),
            argument(call, second, 1, self.src),
        ) else {
            return;
        };
        let on = if value.kind() == "variable_name" {
            unique_value(value, self.src).is_some_and(|v| is_true_value(v, self.src))
        } else {
            value.kind() != "null" && is_true_value(value, self.src)
        };
        if string_value(name, self.src) == Some("debug") && on {
            self.at("S4507", call);
        }
    }

    /// `define()` in `wp-config.php`: `WP_DEBUG` on, `FORCE_SSL_*` off.
    fn wordpress_config(&mut self, call: Node) {
        if self.file != "wp-config.php" {
            return;
        }
        let Some(key) = argument(call, "constant_name", 0, self.src) else {
            return;
        };
        let value = argument(call, "value", 1, self.src);
        let key_is = |k: &str| is_string_with_value(key, self.src, k);
        if key_is("WP_DEBUG") && value.is_some_and(|v| is_true_value(v, self.src)) {
            self.at("S4507", call);
        }
        if (key_is("FORCE_SSL_ADMIN") || key_is("FORCE_SSL_LOGIN"))
            && value.is_some_and(|v| is_false_value(v, self.src))
        {
            self.at("S5332", call);
        }
    }
}

// ------------------------------------------------------------ CORS

/// A string literal that is `expected` once its spaces are gone, whatever
/// its case.
fn is_literally(n: Node, src: &[u8], expected: &str) -> bool {
    if !is_string(n) {
        return false;
    }
    let squeezed: String = text_of(n, src)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    trim_quotes(&squeezed).eq_ignore_ascii_case(expected)
}

impl<'t> Pass<'t, '_> {
    fn cors_header(&mut self, call: Node) {
        if is_name(callee(call))
            && argument(call, "header", 0, self.src)
                .is_some_and(|h| is_literally(h, self.src, "Access-Control-Allow-Origin:*"))
        {
            self.at("S5122", call);
        }
    }

    fn cors_set(&mut self, call: Node) {
        let src = self.src;
        if argument(call, "key", 0, src)
            .is_some_and(|k| is_literally(k, src, "Access-Control-Allow-Origin"))
            && argument(call, "values", 1, src).is_some_and(|v| is_literally(v, src, "*"))
        {
            self.at("S5122", call);
        }
    }

    fn cors_response(&mut self, new: Node) {
        let src = self.src;
        let open = argument(new, "headers", 2, src)
            .map(|h| assigned(h, src))
            .filter(|h| is_array(*h))
            .is_some_and(|h| {
                array_pairs(h).into_iter().any(|(k, v)| {
                    k.is_some_and(|k| is_literally(k, src, "Access-Control-Allow-Origin"))
                        && is_literally(v, src, "*")
                })
            });
        if open {
            self.at("S5122", new);
        }
    }

    /// `cors.php`'s first `return`: its `allowed_origins` listing `*`.
    fn cors_file(&mut self, statement: Node) {
        let src = self.src;
        let Some(array) = statement.named_child(0).filter(|a| is_array(*a)) else {
            return;
        };
        let mut c = array.walk();
        let elements: Vec<Node> = array
            .named_children(&mut c)
            .filter(|e| e.kind() == "array_element_initializer")
            .collect();
        for element in elements {
            let (Some(key), Some(value)) = (element.named_child(0), element.named_child(1)) else {
                continue;
            };
            if is_literally(key, src, "allowed_origins")
                && is_array(value)
                && array_pairs(value)
                    .into_iter()
                    .any(|(_, v)| is_literally(v, src, "*"))
            {
                self.at("S5122", element);
            }
        }
    }

    fn return_statement(&mut self, statement: Node<'t>) {
        if self.file == "cors.php" && !self.cors_done {
            self.cors_done = true;
            self.cors_file(statement);
        }
        if self.path.ends_with("config/mail.php") {
            self.laravel_mail(statement);
        }
    }
}

// ---------------------------------------------------- authorization

impl<'t> Pass<'t, '_> {
    fn method(&mut self, method: Node<'t>) {
        let Some(name) = method.child_by_field_name("name") else {
            return;
        };
        let name = self.text(name).to_lowercase();
        let mut c = method.walk();
        let is_abstract = method
            .children(&mut c)
            .any(|m| m.kind() == "abstract_modifier");
        let voter = "symfony\\component\\security\\core\\authorization\\voter\\";
        if !is_abstract
            && name == "vote"
            && self.in_class(method, &[&format!("{voter}voterinterface")])
        {
            self.voter_returns(method, &|v| v == "ACCESS_ABSTAIN" || v == "ACCESS_DENIED");
        }
        if !is_abstract
            && name == "voteonattribute"
            && self.in_class(method, &[&format!("{voter}voter")])
        {
            self.voter_returns(method, &|v| v == "false");
        }
        if name == "rules" && self.in_class(method, &["illuminate\\foundation\\http\\formrequest"])
        {
            for r in returns(method) {
                if let Some(value) = r.named_child(0) {
                    self.laravel_rules(assigned(value, self.src));
                }
            }
        }
    }

    fn gate(&mut self, call: Node, position: usize) {
        if let Some(callback) = argument(call, "callback", position, self.src)
            && callback.kind() == "anonymous_function"
        {
            self.voter_returns(callback, &|v| v == "false" || v == "null");
        }
    }

    /// Reports a voter none of whose `return`s can deny: on its last
    /// `return`, or on itself when it has none.
    fn voter_returns(&mut self, function: Node, denies: &dyn Fn(&str) -> bool) {
        let all = returns(function);
        if all
            .iter()
            .any(|r| r.named_child(0).is_none_or(|v| self.can_deny(v, denies, 0)))
        {
            return;
        }
        match all.last() {
            Some(last) => self.at("S5808", *last),
            None => self.at("S5808", function),
        }
    }

    fn can_deny(&self, value: Node, denies: &dyn Fn(&str) -> bool, depth: usize) -> bool {
        match value.kind() {
            _ if is_string(value) || is_number(value) => false,
            "boolean" | "null" => denies(&self.text(value).to_lowercase()),
            "class_constant_access_expression" => {
                value.named_child(1).is_some_and(|m| denies(self.text(m)))
            }
            "variable_name" => match unique_value(value, self.src) {
                Some(v) if depth < 10 => self.can_deny(v, denies, depth + 1),
                _ => true,
            },
            "object_creation_expression" => true,
            _ if is_call(value) => {
                called_name(value, self.src).as_deref() != Some("response::allow")
            }
            _ => true,
        }
    }
}

/// Every `return` in a function, those of nested functions too.
fn returns(function: Node) -> Vec<Node> {
    let mut out = Vec::new();
    let mut stack = vec![function];
    while let Some(n) = stack.pop() {
        if n.kind() == "return_statement" {
            out.push(n);
        }
        let mut c = n.walk();
        let kids: Vec<Node> = n.named_children(&mut c).collect();
        stack.extend(kids.into_iter().rev());
    }
    out
}

// --------------------------------------------------------- uploads

/// The upload limit SonarQube allows: 8 MB.
const UPLOAD_LIMIT: u128 = 8_000_000;

impl<'t> Pass<'t, '_> {
    fn file_constraint(&mut self, new: Node<'t>) {
        let args = call_arguments(new);
        let [only] = args.as_slice() else {
            return;
        };
        let Some(options) = super::php_hotspots_read::argument_value(*only) else {
            return;
        };
        let options = assigned(options, self.src);
        if !is_array(options) {
            return;
        }
        match array_value(options, "maxSize", self.src) {
            Some(size) => self.file_size(size),
            None => self.at("S5693", options),
        }
    }

    fn file_size(&mut self, size: Node) {
        static SIZE: LazyLock<Regex> =
            LazyLock::new(|| Regex::new("^([0-9]+)(k|M|Ki|Mi)?$").expect("valid pattern"));
        let size = assigned(size, self.src);
        let bytes = if is_string(size) || is_number(size) {
            let text = trim_quotes(self.text(size));
            let Some(m) = SIZE.captures(text) else {
                return;
            };
            let unit = match m.get(2).map(|u| u.as_str()) {
                Some("k") => 1000,
                Some("M") => 1_000_000,
                Some("Ki") => 1024,
                Some("Mi") => 1_048_576,
                _ => 1,
            };
            m[1].parse::<u128>()
                .unwrap_or(u128::MAX)
                .saturating_mul(unit)
        } else if size.kind() == "null" {
            UPLOAD_LIMIT + 1
        } else {
            0
        };
        if bytes > UPLOAD_LIMIT {
            self.at("S5693", size);
        }
    }

    /// Laravel's validation calls: `validator()`, `Validator::make()`,
    /// and `validate()` on a `Request` parameter.
    fn laravel_validation(&mut self, call: Node<'t>, full: Option<&str>) {
        let full = match full {
            Some(full) => full.to_string(),
            None => match self.parameter_method(call) {
                Some(full) => full,
                None => return,
            },
        };
        let position = match full.as_str() {
            "illuminate\\http\\request::validate" => 0,
            "illuminate\\http\\request::validatewithbag"
            | "illuminate\\support\\facades\\validator::make" => 1,
            "validator" if self.in_class(call, &["app\\http\\controllers\\controller"]) => 1,
            _ => return,
        };
        if let Some(rules) = argument(call, "rules", position, self.src) {
            self.laravel_rules(rules);
        }
    }

    /// `type::method` for a call on a parameter declared with a class.
    fn parameter_method(&self, call: Node) -> Option<String> {
        let object = call.child_by_field_name("object")?;
        if object.kind() != "variable_name" {
            return None;
        }
        let name = self.text(object);
        let function = std::iter::successors(call.parent(), Node::parent).find(|p| {
            matches!(
                p.kind(),
                "function_definition"
                    | "method_declaration"
                    | "anonymous_function"
                    | "arrow_function"
            )
        })?;
        let parameters = function.child_by_field_name("parameters")?;
        let mut c = parameters.walk();
        let parameter = parameters.named_children(&mut c).find(|p| {
            p.child_by_field_name("name")
                .is_some_and(|n| self.text(n) == name)
        })?;
        let mut kind = parameter.child_by_field_name("type")?;
        if kind.kind() == "optional_type" {
            kind = kind.named_child(0)?;
        }
        if kind.kind() != "named_type" {
            return None;
        }
        let class = kind.named_child(0).filter(|n| is_name(*n))?;
        let method = self.text(call.child_by_field_name("name")?).to_lowercase();
        Some(format!(
            "{}::{method}",
            qualified(class, self.root, self.src)
        ))
    }

    fn laravel_rules(&mut self, rules: Node) {
        static MAX: LazyLock<Regex> =
            LazyLock::new(|| Regex::new("^max:([0-9]+)$").expect("valid pattern"));
        if !is_array(rules) {
            return;
        }
        for (_, definition) in array_pairs(rules) {
            let values: Vec<String> = if let Some(s) = string_value(definition, self.src) {
                s.split('|').map(str::to_string).collect()
            } else if is_array(definition) {
                array_pairs(definition)
                    .into_iter()
                    .filter_map(|(_, v)| string_value(v, self.src).map(str::to_string))
                    .collect()
            } else {
                continue;
            };
            if !values.iter().any(|v| v == "file") {
                continue;
            }
            let max = values.iter().find_map(|v| {
                MAX.captures(v).map(|m| {
                    m[1].parse::<u128>()
                        .unwrap_or(u128::MAX)
                        .saturating_mul(1000)
                })
            });
            if max.is_none_or(|m| m > UPLOAD_LIMIT) {
                self.at("S5693", definition);
            }
        }
    }
}

// ---------------------------------------------------------- queries

impl<'t> Pass<'t, '_> {
    /// `mysqli_query()` and its kin.
    fn query_function(&mut self, call: Node, name: &str) {
        if !(call.kind() == "function_call_expression" && is_name(callee(call))) {
            return;
        }
        let position = match name {
            "mssql_query" | "mysql_query" | "mysql_unbuffered_query" => 0,
            "mysql_db_query" | "pg_send_query" | "mysqli_query" | "mysqli_real_query"
            | "mysqli_multi_query" | "mysqli_send_query" => 1,
            "pg_query" => match call_arguments(call).len() {
                1 => 0,
                2 => 1,
                _ => return,
            },
            _ => return,
        };
        if argument(call, "query", position, self.src).is_some_and(|q| self.is_formatted(q)) {
            self.at("S2077", callee(call));
        }
    }

    /// `query()` and its kin on a `PDO` or `mysqli` object.
    fn query_method(&mut self, call: Node) {
        let (Some(object), Some(name)) = (
            call.child_by_field_name("object"),
            call.child_by_field_name("name")
                .filter(|n| n.kind() == "name"),
        ) else {
            return;
        };
        let method = self.text(name).to_lowercase();
        let argument_name = if matches!(
            method.as_str(),
            "query" | "real_query" | "multi_query" | "send_query"
        ) && self.may_be_new(object, "mysqli")
        {
            "query"
        } else if matches!(method.as_str(), "exec" | "query" | "prepare")
            && self.may_be_new(object, "pdo")
        {
            "statement"
        } else {
            return;
        };
        if argument(call, argument_name, 0, self.src).is_some_and(|q| self.is_formatted(q)) {
            self.at("S2077", call);
        }
    }

    /// Whether the object is, or a variable is assigned anywhere in its
    /// function, a `new` of `class`.
    fn may_be_new(&self, object: Node, class: &str) -> bool {
        let object = unparenthesized(object);
        let is_new = |n: Node| {
            let n = unparenthesized(n);
            n.kind() == "object_creation_expression"
                && created_class(n)
                    .and_then(|c| name_of(c, self.src))
                    .is_some_and(|c| c.eq_ignore_ascii_case(class))
        };
        if is_new(object) {
            return true;
        }
        if object.kind() != "variable_name" {
            return false;
        }
        let name = self.text(object);
        let Some(scope) = std::iter::successors(object.parent(), Node::parent).find(|p| {
            matches!(
                p.kind(),
                "function_definition" | "method_declaration" | "anonymous_function" | "program"
            )
        }) else {
            return false;
        };
        super::php_parity2::own_nodes(scope).into_iter().any(|a| {
            matches!(
                a.kind(),
                "assignment_expression" | "reference_assignment_expression"
            ) && a
                .child_by_field_name("left")
                .is_some_and(|l| l.kind() == "variable_name" && self.text(l) == name)
                && a.child_by_field_name("right").is_some_and(is_new)
        })
    }

    /// A query built from values that aren't constants: an interpolated
    /// string, or a concatenation with such a part.
    fn is_formatted(&self, query: Node) -> bool {
        let variable_is_safe = |v: Node| is_literal(assigned(v, self.src));
        if query.kind() == "encapsed_string" && !is_string(query) {
            let mut c = query.walk();
            return query
                .named_children(&mut c)
                .filter(|k| !matches!(k.kind(), "string_content" | "escape_sequence"))
                .any(|k| k.kind() != "variable_name" || !variable_is_safe(k));
        }
        if operands(query, ".", self.src).is_none() {
            return false;
        }
        concatenated(query, self.src).into_iter().any(|part| {
            if is_literal(part) {
                false
            } else if part.kind() == "variable_name" {
                !variable_is_safe(part)
            } else {
                true
            }
        })
    }
}

// ------------------------------------------------- literals, names

/// The words that make a name or a query parameter a password's.
const CREDENTIAL_WORDS: &[&str] = &["password", "passwd", "pwd"];

impl<'t> Pass<'t, '_> {
    fn string(&mut self, literal: Node) {
        self.credential_query(literal);
        self.credential_uri(literal);
        self.cleartext(literal);
    }

    /// `password=value` in a literal.
    fn credential_query(&mut self, literal: Node) {
        let lower = self.text(literal).to_ascii_lowercase();
        if CREDENTIAL_WORDS
            .iter()
            .any(|word| has_parameter(&lower, word))
        {
            self.at("S2068", literal);
        }
    }

    /// A URL with a user and a password.
    fn credential_uri(&mut self, literal: Node) {
        let value = trim_quotes(self.text(literal));
        let Some(user_info) = parse_uri(value).and_then(|u| u.user_info) else {
            return;
        };
        let parts: Vec<&str> = user_info.split(':').collect();
        let parts: Vec<&str> = {
            let mut p = parts;
            while p.last().is_some_and(|s| s.is_empty()) {
                p.pop();
            }
            p
        };
        let test_credential = matches!(user_info.as_str(), "user:password" | "username:password");
        if parts.len() >= 2 && parts[0] != parts[1] && !test_credential {
            self.at("S2068", literal);
        }
    }

    fn cleartext(&mut self, literal: Node) {
        let value = trim_quotes(self.text(literal))
            .trim_matches(|c: char| c <= ' ')
            .to_lowercase();
        if value.is_empty() || value.chars().any(|c| " \t\n\x0B\x0C\r".contains(c)) {
            return;
        }
        if !CLEARTEXT_PREFIXES.iter().any(|p| value.starts_with(p)) {
            return;
        }
        let exception = if CLEARTEXT_PREFIXES.contains(&value.as_str()) {
            !literal
                .parent()
                .is_some_and(|p| operands(p, ".", self.src).is_some())
        } else {
            has_exception_host(&value)
        };
        if !exception {
            self.at("S5332", literal);
        }
    }

    /// `$password = '...'`, `$this->password = '...'`.
    fn assignment(&mut self, assignment: Node) {
        let (Some(left), Some(right)) = (
            assignment.child_by_field_name("left"),
            assignment.child_by_field_name("right"),
        ) else {
            return;
        };
        let target = match left.kind() {
            "variable_name" => Some(left),
            "member_access_expression" | "nullsafe_member_access_expression" => {
                left.child_by_field_name("name")
            }
            "scoped_property_access_expression" => left.child_by_field_name("name"),
            _ => None,
        };
        if let Some(target) = target {
            self.credential_variable(target, right);
        }
    }

    /// A property, constant or static variable declared with a value.
    fn declaration(&mut self, declaration: Node) {
        let (name, value) = match declaration.kind() {
            "property_element" => (
                declaration.child_by_field_name("name"),
                declaration.child_by_field_name("default_value"),
            ),
            "static_variable_declaration" => (
                declaration.child_by_field_name("name"),
                declaration.child_by_field_name("value"),
            ),
            _ => (declaration.named_child(0), declaration.named_child(1)),
        };
        if let (Some(name), Some(value)) = (name, value) {
            self.credential_variable(name, value);
        }
    }

    fn credential_variable(&mut self, name: Node, value: Node) {
        if !is_string(value) {
            return;
        }
        let lower_name = self.text(name).to_lowercase();
        let Some(word) = CREDENTIAL_WORDS.iter().find(|w| lower_name.contains(*w)) else {
            return;
        };
        let raw = self.text(value);
        if trim_quotes(raw).is_empty() {
            return;
        }
        if !raw.to_lowercase().contains(word) {
            self.at("S2068", name);
        }
    }
}

/// Whether a literal's text (in lower case) has `word=` the way SonarQube's
/// `word=(?!([\?:']|%s))..` finds it: not followed by `?`, `:`, `'` or
/// `%s`, and followed by two characters on the same line.
fn has_parameter(lower: &str, word: &str) -> bool {
    let needle = format!("{word}=");
    lower.match_indices(&needle).any(|(i, _)| {
        let rest = &lower[i + needle.len()..];
        if rest.starts_with(['?', ':', '\'']) || rest.starts_with("%s") {
            return false;
        }
        let mut next = rest.chars();
        let on_the_line = |c: Option<char>| {
            c.is_some_and(|c| !matches!(c, '\n' | '\r' | '\u{85}' | '\u{2028}' | '\u{2029}'))
        };
        on_the_line(next.next()) && on_the_line(next.next())
    })
}

// ------------------------------------------------------------- mail

impl<'t> Pass<'t, '_> {
    /// `config/mail.php`'s SMTP mailers.
    fn laravel_mail(&mut self, statement: Node<'t>) {
        let Some(config) = statement.named_child(0).filter(|c| is_array(*c)) else {
            return;
        };
        let Some(mailers) = array_value(config, "mailers", self.src).filter(|m| is_array(*m))
        else {
            return;
        };
        for (key, mailer) in array_pairs(mailers) {
            let Some(key) = key.filter(|_| is_array(mailer)) else {
                continue;
            };
            let smtp = array_value(mailer, "transport", self.src)
                .is_some_and(|t| string_value(t, self.src) == Some("smtp"));
            if smtp {
                self.laravel_mails.push(Mail {
                    definition: key,
                    swift: false,
                    host: array_value(mailer, "host", self.src),
                    encryption: array_value(mailer, "encryption", self.src),
                    unknown: false,
                });
            }
        }
    }

    /// The `new` a transport method is called on, through variables and
    /// chained calls.
    fn mail_object(&self, mut object: Node<'t>) -> Option<Node<'t>> {
        for _ in 0..20 {
            let value = unparenthesized(assigned(object, self.src));
            if value.kind() == "object_creation_expression" {
                return Some(value);
            }
            if !is_object_call(object) {
                return None;
            }
            object = object.child_by_field_name("object")?;
        }
        None
    }

    fn mails(&mut self) -> Vec<Mail<'t>> {
        let mut mails: Vec<Mail<'t>> = self
            .mail_objects
            .iter()
            .map(|&new| {
                let swift = created_class(new)
                    .is_some_and(|c| qualified(c, self.root, self.src) == "swift_smtptransport");
                Mail {
                    definition: new,
                    swift,
                    host: swift.then(|| argument(new, "host", 0, self.src)).flatten(),
                    encryption: swift
                        .then(|| argument(new, "encryption", 2, self.src))
                        .flatten(),
                    unknown: false,
                }
            })
            .collect();
        let mut uses = self.member_uses.clone();
        uses.sort_by_key(Node::end_byte);
        for using in uses {
            let Some(object) = using.child_by_field_name("object") else {
                continue;
            };
            let Some(new) = self.mail_object(object) else {
                continue;
            };
            if let Some(mail) = mails.iter_mut().find(|m| m.definition.id() == new.id()) {
                configure(mail, using, self.src);
            }
        }
        mails
    }

    fn finish(&mut self) {
        if self.password_hash {
            for salt in std::mem::take(&mut self.salts) {
                self.out.push(Finding {
                    rule: "S2053",
                    at: salt,
                });
            }
        }
        let mut mails = self.mails();
        mails.append(&mut self.laravel_mails);
        for mail in mails {
            if is_cleartext(&mail, self.src) {
                self.at("S5332", mail.encryption.unwrap_or(mail.definition));
            }
        }
    }
}

/// A Swift transport's `setHost()`/`setEncryption()`, a PHPMailer's
/// `Host`/`SMTPSecure`.
fn configure<'t>(mail: &mut Mail<'t>, using: Node<'t>, src: &[u8]) {
    let name = using.child_by_field_name("name");
    let named = name.filter(|n| n.kind() == "name").map(|n| text_of(n, src));
    if is_object_call(using) {
        if !mail.swift || call_arguments(using).len() != 1 {
            return;
        }
        let Some(method) = named else {
            mail.unknown = true;
            return;
        };
        let value = call_arguments(using)
            .first()
            .and_then(|a| super::php_hotspots_read::argument_value(*a));
        if method.eq_ignore_ascii_case("setEncryption") {
            mail.encryption = value;
        } else if method.eq_ignore_ascii_case("setHost") {
            mail.host = value;
        }
        return;
    }
    let Some(assignment) = using
        .parent()
        .filter(|p| p.kind() == "assignment_expression")
        .filter(|p| {
            p.child_by_field_name("left")
                .is_some_and(|l| l.id() == using.id())
        })
    else {
        return;
    };
    if mail.swift {
        return;
    }
    let value = assignment.child_by_field_name("right");
    match named {
        None => mail.unknown = true,
        Some("SMTPSecure") => mail.encryption = value,
        Some("Host") => mail.host = value,
        Some(_) => {}
    }
}

fn is_cleartext(mail: &Mail, src: &[u8]) -> bool {
    static LOOPBACK: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^127(?:\.[0-9]+){0,2}\.[0-9]+$|^(?:0*:){0,7}?:?0*1$").expect("valid pattern")
    });
    let encryption_insecure = mail.encryption.is_none_or(|e| {
        let e = assigned(e, src);
        match string_value(e, src) {
            Some(v) => !matches!(v.to_lowercase().as_str(), "ssl" | "tls"),
            None => e.kind() == "null",
        }
    });
    let host_insecure = mail.host.is_some_and(|h| {
        string_value(assigned(h, src), src).is_some_and(|v| {
            let v = v.to_lowercase();
            !(v == "localhost" || v.starts_with("ssl://") || v.starts_with("tls://"))
                && !LOOPBACK.is_match(&v)
        })
    });
    !mail.unknown && encryption_insecure && host_insecure
}

#[cfg(test)]
mod tests {
    use crate::analysis::tests::flagged_php as flagged;

    #[test]
    fn credentials_in_names_queries_and_uris() {
        let src = "$password = 'hunter2';
$password = '';
$password = 'password';
$db_pwd = \"s3cret\";
$url = 'mysql://root:toor@db/x';
$url = 'mysql://user:password@db/x';
$url = 'mysql://admin:admin@db/x';
$q = 'user=a&password=xy';
$q = 'password=?';
$q = 'password=%s';
";
        assert_eq!(flagged("php/hardcoded-credentials", src), [1, 4, 5, 8]);
    }

    #[test]
    fn clear_text_urls_except_local_namespace_and_example_hosts() {
        let src = "$a = 'http://api.acme.io/v1';
$b = 'ftp://files.acme.io';
$c = 'telnet://router';
$d = 'http://localhost/x';
$e = 'http://127.0.0.1:8080';
$f = 'http://www.w3.org/2000/svg';
$g = 'http://docs.example.com';
$h = 'http://';
$i = 'http://' . $host;
$j = 'ws://socket.acme.io';
$k = 'https://acme.io';
ftp_connect($host);
";
        assert_eq!(flagged("php/cleartext-url", src), [1, 2, 3, 9, 12]);
    }

    #[test]
    fn cookies_without_flags() {
        let src = "setcookie('a', $v);
setcookie('a', $v, 0, '/', '', true, true);
setcookie('a', $v, 0, '/', '', false, false);
setcookie('a', 'hardcoded');
setcookie('a', $v, 0);
setcookie('a', '1', 0, '/', '', true, false);
";
        assert_eq!(flagged("php/cookie-not-httponly", src), [1, 3, 6]);
        assert_eq!(flagged("php/cookie-not-secure", src), [1, 3, 4]);
    }

    #[test]
    fn weak_hashes_ciphers_and_randomness() {
        let src = "md5($x);
hash('sha1', $x);
hash('sha256', $x);
openssl_encrypt($x, 'des-cbc', $k);
openssl_encrypt($x, 'aes-256-ecb', $k);
openssl_encrypt($x, 'aes-256-gcm', $k);
rand();
random_int(1, 6);
eval($code);
";
        assert_eq!(flagged("php/weak-hash", src), [1, 2]);
        assert_eq!(flagged("php/weak-cipher", src), [4]);
        assert_eq!(flagged("php/insecure-cipher-mode", src), [5]);
        assert_eq!(flagged("php/weak-random", src), [7]);
        assert_eq!(flagged("php/eval", src), [9]);
    }

    #[test]
    fn tls_verification_and_file_modes() {
        let src = "curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 0);
curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);
chmod($f, 0777);
chmod($f, 0750);
umask(0000);
";
        assert_eq!(flagged("php/tls-unverified", src), [1]);
        assert_eq!(flagged("php/tls-hostname-unverified", src), [3]);
        assert_eq!(flagged("php/permissive-file-mode", src), [5, 7]);
    }

    #[test]
    fn salts_only_count_where_password_hash_is_used() {
        let with = "password_hash($p, PASSWORD_BCRYPT, ['salt' => 'fixed']);\ncrypt($p, 'ab');\n";
        assert_eq!(flagged("php/static-salt", with), [1, 2]);
    }
}
