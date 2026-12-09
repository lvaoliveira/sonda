//! SonarQube's PHP security rules on the probe files SonarQube 26.7 was run
//! on (ADR-0041): for each key, the lines it reported in each probe, which
//! the rule under that key must report, no more and no fewer.

use super::slang_tests::{Expected, Keys, Probes, check};
use crate::lang::Lang;

#[test]
fn php_security_probes() {
    check(Lang::Php, KEYS, PROBES, EXPECTED);
}

const KEYS: Keys = &[
    ("S1523", &["php/eval"]),
    ("S2053", &["php/static-salt"]),
    ("S2068", &["php/hardcoded-credentials"]),
    ("S2077", &["php/sql-concatenation"]),
    ("S2092", &["php/cookie-not-secure"]),
    ("S2115", &["php/empty-db-password"]),
    ("S2245", &["php/weak-random"]),
    ("S2612", &["php/permissive-file-mode"]),
    ("S2755", &["php/xxe"]),
    ("S3330", &["php/cookie-not-httponly"]),
    ("S4423", &["php/weak-tls-version"]),
    ("S4426", &["php/weak-key-size"]),
    ("S4433", &["php/ldap-anonymous-bind"]),
    ("S4502", &["php/csrf-disabled"]),
    ("S4507", &["php/debug-enabled"]),
    ("S4790", &["php/weak-hash"]),
    ("S4830", &["php/tls-unverified"]),
    ("S5122", &["php/cors-any-origin"]),
    ("S5328", &["php/session-id-from-input"]),
    ("S5332", &["php/cleartext-url"]),
    ("S5527", &["php/tls-hostname-unverified"]),
    ("S5542", &["php/insecure-cipher-mode"]),
    ("S5547", &["php/weak-cipher"]),
    ("S5693", &["php/upload-size-unlimited"]),
    ("S5808", &["php/voter-always-grants"]),
    ("S5876", &["php/session-fixation-disabled"]),
];

const EXPECTED: Expected = &[
    ("b5/calls.php", "S1523", &[3, 4, 5]),
    ("b5/calls.php", "S2053", &[61, 63, 64, 66, 67, 68, 70]),
    ("b5/calls.php", "S2092", &[76, 77, 79, 88, 90, 91, 93, 94]),
    ("b5/calls.php", "S2245", &[6, 7, 8]),
    ("b5/calls.php", "S3330", &[77, 79, 80, 81, 82, 85, 87, 88]),
    ("b5/calls.php", "S4423", &[53, 55, 56]),
    ("b5/calls.php", "S4433", &[15, 16, 18, 19, 20, 23]),
    ("b5/calls.php", "S4790", &[72]),
    ("b5/calls.php", "S4830", &[36, 37, 38, 39, 51, 52]),
    ("b5/calls.php", "S5328", &[28, 30, 32]),
    ("b5/calls.php", "S5527", &[42, 43, 48, 49]),
    ("b5/config/mail.php", "S5332", &[8, 15]),
    ("b5/config/packages/framework.php", "S4502", &[3, 5]),
    ("b5/cors.php", "S5122", &[4, 6]),
    ("b5/crypto.php", "S2068", &[19]),
    (
        "b5/crypto.php",
        "S2115",
        &[3, 5, 6, 9, 10, 11, 12, 15, 17, 18, 20],
    ),
    (
        "b5/crypto.php",
        "S2612",
        &[94, 96, 98, 103, 104, 107, 108, 109],
    ),
    (
        "b5/crypto.php",
        "S2755",
        &[117, 119, 120, 122, 124, 125, 127],
    ),
    ("b5/crypto.php", "S4423", &[77, 78, 80, 83, 86, 88, 90]),
    ("b5/crypto.php", "S4426", &[66, 69, 71]),
    (
        "b5/crypto.php",
        "S4790",
        &[24, 25, 26, 28, 30, 32, 33, 34, 38, 42, 48],
    ),
    ("b5/crypto.php", "S5542", &[52, 56, 57, 59, 62, 63]),
    ("b5/crypto.php", "S5547", &[52, 54, 55, 59]),
    ("b5/frameworks.php", "S2755", &[42]),
    ("b5/frameworks.php", "S3330", &[27, 28]),
    (
        "b5/frameworks.php",
        "S4502",
        &[20, 24, 49, 50, 61, 167, 168],
    ),
    ("b5/frameworks.php", "S4507", &[136, 137, 140, 142]),
    ("b5/frameworks.php", "S5122", &[30, 32, 34]),
    ("b5/frameworks.php", "S5332", &[147, 152, 159]),
    (
        "b5/frameworks.php",
        "S5693",
        &[36, 38, 39, 40, 41, 108, 114, 116],
    ),
    ("b5/frameworks.php", "S5808", &[70, 85, 96, 122]),
    ("b5/frameworks.php", "S5876", &[163, 165, 166]),
    ("b5/salt.php", "S2053", &[3, 5]),
    (
        "b5/texts.php",
        "S2068",
        &[
            3, 5, 6, 8, 11, 12, 13, 14, 18, 20, 21, 22, 23, 24, 27, 28, 30, 33, 35,
        ],
    ),
    (
        "b5/texts.php",
        "S2077",
        &[83, 84, 85, 87, 91, 92, 93, 96, 97, 98, 101, 102, 105, 109],
    ),
    (
        "b5/texts.php",
        "S5332",
        &[
            42, 46, 48, 49, 51, 52, 54, 55, 56, 58, 61, 63, 65, 67, 69, 70, 71, 72, 73, 74, 75, 76,
            77,
        ],
    ),
    ("b5/wp-config.php", "S4507", &[2, 7]),
    ("b5/wp-config.php", "S5332", &[4, 5]),
];

const PROBES: Probes = &[
    ("b5/calls.php", PROBE_CALLS_PHP, None),
    ("b5/config/mail.php", PROBE_CONFIG_MAIL_PHP, None),
    (
        "b5/config/packages/framework.php",
        PROBE_CONFIG_PACKAGES_FRAMEWORK_PHP,
        None,
    ),
    ("b5/cors.php", PROBE_CORS_PHP, None),
    ("b5/crypto.php", PROBE_CRYPTO_PHP, None),
    ("b5/frameworks.php", PROBE_FRAMEWORKS_PHP, None),
    ("b5/salt.php", PROBE_SALT_PHP, None),
    ("b5/texts.php", PROBE_TEXTS_PHP, None),
    ("b5/wp-config.php", PROBE_WP_CONFIG_PHP, None),
];

const PROBE_CALLS_PHP: &str = r####"<?php
function code($code, $x) {
    eval($code);
    eval('return 1;');
    EVAL($x);
    $a = rand();
    $b = mt_rand(1, 6);
    $c = \rand();
    $d = random_int(1, 6);
    $e = $obj->rand();
    $f = Foo::mt_rand();
}

function ldap($c, $dn, $pw) {
    ldap_bind($c);
    ldap_bind($c, $dn);
    ldap_bind($c, $dn, $pw);
    ldap_bind($c, '', $pw);
    ldap_bind($c, $dn, null);
    ldap_bind($c, $dn, '  ');
    ldap_bind($c, bind_password: $pw, bind_rdn: $dn);
    $empty = '';
    ldap_bind($c, $dn, $empty);
}

function sessions($id) {
    session_id();
    session_id($id);
    session_id(session_create_id());
    session_id($_GET['sid']);
    session_id(SESSION_CREATE_ID('x'));
    session_id($this->session_create_id());
}

function curl($ch, $v) {
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, 0);
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, FALSE);
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, '0');
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, $v);
    curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 0);
    curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, false);
    curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 1);
    curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);
    curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, true);
    curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, $v);
    curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 3);
    curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, null);
    $opt = CURLOPT_SSL_VERIFYPEER;
    curl_setopt($ch, $opt, false);
    curl_setopt($ch, value: false, option: CURLOPT_SSL_VERIFYPEER);
    curl_setopt($ch, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_1);
    curl_setopt($ch, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2);
    curl_setopt($ch, CURLOPT_SSLVERSION, \CURL_SSLVERSION_SSLv3);
    $weak = CURL_SSLVERSION_TLSv1;
    curl_setopt($ch, CURLOPT_SSLVERSION, $weak);
}

function salts($p, $salt) {
    hash_pbkdf2('sha256', $p, 'static-salt', 1000);
    hash_pbkdf2('sha256', $p, $salt, 1000);
    hash_pbkdf2('sha256', $p, $_GET['salt'], 1000);
    hash_pbkdf2('sha256', $p, $_SESSION['s'], 1000);
    $fixed = 'abc';
    hash_pbkdf2('sha256', $p, $fixed, 1000);
    crypt($p);
    crypt($p, 'xy');
    crypt($p, $salt);
    crypt($p, "\$2y\$07\$usesomesillystring\$");
    crypt($p, "$salt");
    hash_pbkdf2('md5', $p, random_bytes(16), 1000);
}

function cookies($v, $s) {
    setcookie('a');
    setcookie('a', $v);
    setcookie('a', $v, ['secure' => true]);
    setcookie('a', $v, 0, '/', '', false);
    setcookie('a', $v, 0, '/', '', true);
    setcookie('a', $v, 0, '/', '', $s);
    setcookie('a', $v, 0, '/', '', true, false);
    setcookie('a', $v, 0, '/', '', true, true);
    setcookie('a', 'fixed', 0, '/', '', true);
    setcookie('a', 'true', 0, '/', '', true, false);
    setcookie('a', null, 0, '/', '', true);
    setcookie('a', 1, 0, '/', '', true, 0);
    setrawcookie('a', $v, 0, '/', '', null);
    setcookie('a', $v, secure: true, httponly: true);
    setcookie('a', $v, secure: 0);
    session_set_cookie_params(3600);
    session_set_cookie_params(3600, '/', '', true);
    session_set_cookie_params(3600, '/', '', false);
    session_set_cookie_params(['secure' => true]);
}
"####;

const PROBE_CONFIG_MAIL_PHP: &str = r####"<?php
return [
    'default' => 'smtp',
    'mailers' => [
        'smtp' => [
            'transport' => 'smtp',
            'host' => 'smtp.mailgun.org',
            'encryption' => null,
        ],
        'secure' => [
            'transport' => 'smtp',
            'host' => 'smtp.mailgun.org',
            'encryption' => 'tls',
        ],
        'plain' => [
            'transport' => 'smtp',
            'host' => 'smtp.mailgun.org',
        ],
        'local' => [
            'transport' => 'smtp',
            'host' => '127.0.0.1',
        ],
        'ses' => ['transport' => 'ses'],
    ],
];
"####;

const PROBE_CONFIG_PACKAGES_FRAMEWORK_PHP: &str = r####"<?php
return static function ($container) {
    $container->parameters()->set('csrf_protection', false);
    $container->parameters()->set('csrf_protection', true);
    $container->extension('framework', ['csrf_protection' => false]);
    $container->loadFromExtension('framework', ['csrf_protection' => false]);
};
"####;

const PROBE_CORS_PHP: &str = r####"<?php
return [
    'paths' => ['api/*'],
    'allowed_origins' => ['*'],
    'allowed_methods' => ['*'],
    'allowed_origins' => ['https://a.com', ' * '],
];
"####;

const PROBE_CRYPTO_PHP: &str = r####"<?php
function db($h, $u, $p) {
    $a = new mysqli($h, $u, '');
    $b = new mysqli($h, $u, $p);
    $c = mysqli_connect($h, $u, "");
    $d = new PDO('mysql:host=x', $u, '');
    $e = new \PDO('mysql:host=x', $u, ' ');
    $empty = '';
    $f = new PDO('mysql:host=x', $u, $empty);
    $g = oci_connect($u, '');
    $h2 = sqlsrv_connect($h, ['UID' => $u, 'PWD' => '']);
    $info = array('UID' => $u, 'PWD' => '');
    $i = sqlsrv_connect($h, $info);
    $j = sqlsrv_connect($h, ['pwd' => '']);
    $k = pg_connect("host=localhost user=a password=''");
    $l = pg_connect("host=localhost user=a password=" . $p);
    $m = pg_connect("host=localhost user=a password=");
    $n = pg_connect("host=localhost user=" . $u . " password=");
    $o = pg_connect('host=localhost password=secret');
    $q = new mysqli(passwd: '', hostname: $h);
}

function hashes($s, $algo) {
    md5($s);
    sha1($s);
    \md5($s);
    $x->md5($s);
    hash('md5', $s);
    hash('sha256', $s);
    hash('SHA1', $s);
    hash($algo, $s);
    hash_init('md4');
    hash_pbkdf2('sha1', $s, random_bytes(8), 10);
    mhash(MHASH_MD5, $s);
    mhash(MHASH_SHA256, $s);
    substr(md5($s), 0, 8);
    mb_substr(sha1($s), 0, 8);
    substr('a', md5($s));
    wp_cache_get(md5($s), 'group');
    wp_cache_set('key_' . md5($s), $s);
    get_transient('t_' . md5($s) . '_x');
    wp_cache_get('group', md5($s));
    substr(hash('md5', $s), 0, 4);
    hash_file('md5', $s);
    md5_file($s);
    crc32($s);
    $weak = 'sha1';
    hash($weak, $s);
}

function ciphers($d, $k, $iv, $m) {
    mcrypt_encrypt(MCRYPT_DES, $k, $d, 'ecb');
    mcrypt_encrypt(MCRYPT_RIJNDAEL_128, $k, $d, MCRYPT_MODE_ECB);
    mcrypt_encrypt(MCRYPT_BLOWFISH, $k, $d, 'cbc');
    openssl_encrypt($d, 'des-ede3', $k, 0, $iv);
    openssl_encrypt($d, 'aes-256-ecb', $k, 0, $iv);
    openssl_encrypt($d, 'AES-128-ECB', $k);
    openssl_encrypt($d, 'aes-256-gcm', $k, 0, $iv);
    openssl_encrypt($d, 'bf-ecb', $k);
    openssl_decrypt($d, 'des-ede3', $k);
    openssl_encrypt($d, $m, $k);
    openssl_public_encrypt($d, $out, $k);
    openssl_public_encrypt($d, $out, $k, OPENSSL_PKCS1_PADDING);
    openssl_public_encrypt($d, $out, $k, OPENSSL_PKCS1_OAEP_PADDING);
    openssl_public_encrypt($d, $out, $k, $m);
    openssl_pkey_new(['private_key_bits' => 1024, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    openssl_pkey_new(['private_key_bits' => 4096, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    openssl_pkey_new(['private_key_bits' => 1024, 'private_key_type' => OPENSSL_KEYTYPE_EC]);
    openssl_pkey_new(['private_key_bits' => 0x400, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    $bits = 512;
    $cfg = array('private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => $bits);
    openssl_pkey_new($cfg);
    openssl_pkey_new(['private_key_bits' => 1024]);
}

function streams($s, $opts) {
    stream_context_create(['ssl' => ['crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_1_CLIENT]]);
    stream_context_create(['SSL' => ['crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_0_CLIENT]]);
    stream_context_create(['ssl' => ['crypto_method' => STREAM_CRYPTO_METHOD_TLS_CLIENT]]);
    $ctx = ['ssl' => ['crypto_method' => STREAM_CRYPTO_METHOD_ANY_CLIENT]];
    stream_context_create($ctx);
    $o = [];
    $o['ssl'] = ['crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_0_SERVER];
    stream_context_create($o);
    $p = [];
    $p['ssl']['crypto_method'] = STREAM_CRYPTO_METHOD_TLSv1_1_SERVER;
    stream_context_create($p);
    stream_socket_enable_crypto($s, true, STREAM_CRYPTO_METHOD_TLS_CLIENT);
    stream_socket_enable_crypto($s, true, STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT);
    stream_socket_enable_crypto($s, true, STREAM_CRYPTO_METHOD_SSLv23_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT);
}

function modes($f, $fs, $m) {
    chmod($f, 0777);
    chmod($f, 0750);
    chmod($f, 0644);
    chmod($f, 0640);
    chmod($f, 511);
    chmod($f, "504");
    chmod($f, '0777');
    chmod($f, $m);
    $mode = 0775;
    chmod($f, $mode);
    $fs->chmod($f, 0777);
    $fs->chmod($f, 0777, 0007);
    $fs->chmod($f, 0750);
    Filesystem::chmod($f, 0777);
    umask(0);
    umask(0022);
    umask(0027);
    umask(0777);
    umask();
    $fs->umask(0);
}

function xml($x, $r, $flags) {
    simplexml_load_string($x, 'SimpleXMLElement', LIBXML_NOENT);
    simplexml_load_string($x, 'SimpleXMLElement', LIBXML_NONET);
    simplexml_load_string($x, 'SimpleXMLElement', LIBXML_DTDLOAD | LIBXML_NOENT);
    simplexml_load_string($x, 'SimpleXMLElement', (LIBXML_NOENT));
    $o = LIBXML_NOENT | LIBXML_NOCDATA;
    simplexml_load_string($x, 'SimpleXMLElement', $o);
    $doc = new DOMDocument();
    $doc->loadXML($x, LIBXML_NOENT);
    $doc->load($x, LIBXML_NOENT);
    $doc->loadHTML($x, LIBXML_NOENT);
    $r->setParserProperty(XMLReader::SUBST_ENTITIES, true);
    $r->setParserProperty(XMLReader::SUBST_ENTITIES, false);
    $r->setParserProperty(XMLReader::VALIDATE, true);
    simplexml_load_file($x, null, LIBXML_NOENT);
}
"####;

const PROBE_FRAMEWORKS_PHP: &str = r####"<?php
namespace App\Http;

use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\Form\AbstractType;
use Symfony\Component\HttpFoundation\Cookie;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Security\Core\Authorization\Voter\Voter;
use Symfony\Component\Security\Core\Authorization\Voter\VoterInterface;
use Symfony\Component\Validator\Constraints as Assert;
use Illuminate\Foundation\Http\Middleware\VerifyCsrfToken as Middleware;
use Illuminate\Foundation\Http\FormRequest;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Validator;
use Cake\Utility\Xml;

class C extends AbstractController {
    function a() {
        $this->createForm(T::class, null, ['csrf_protection' => false]);
        $this->createForm(T::class, null, ['csrf_protection' => true]);
        $off = false;
        $this->createForm(T::class, null, [
            'csrf_protection' => $off,
        ]);
        $this->createForm(T::class, null, ['csrf_protection' => null]);
        $cookie = new Cookie('n', 'v', 0, '/', null, true, false);
        $cookie2 = Cookie::create('n', 'v', 0, '/', null, true, false);
        $cookie3 = Cookie::create('n', 'v', 0, '/', null, true, true);
        $r = new Response('x', 200, ['Access-Control-Allow-Origin' => '*']);
        $r2 = new Response('x', 200, ['Access-Control-Allow-Origin' => 'https://a.com']);
        $r->headers->set('Access-Control-Allow-Origin', '*');
        $r->headers->set('Access-Control-Allow-Origin', 'https://a.com');
        header('Access-Control-Allow-Origin: *');
        header('Access-Control-Allow-Origin:https://a.com');
        $c = new Assert\File(['maxSize' => '10M']);
        $c2 = new Assert\File(['maxSize' => '2M']);
        $c3 = new Assert\File(['mimeTypes' => ['a']]);
        $c4 = new Assert\File(['maxSize' => 9000000]);
        $c5 = new Assert\File(['maxSize' => '9Mi']);
        $c6 = new Assert\File(['maxSize' => null]);
        Xml::build($x, ['loadEntities' => true]);
        Xml::build($x, ['loadEntities' => false]);
    }
}

class T extends AbstractType {
    function configureOptions($resolver) {
        $resolver->setDefaults(['csrf_protection' => false]);
        $resolver->setDefaults(['csrf_protection' => 0]);
    }
}

class NotForm {
    function configureOptions($resolver) {
        $resolver->setDefaults(['csrf_protection' => false]);
    }
}

class VerifyCsrfToken extends Middleware {
    protected $except = ['stripe/*'];
}

class EmptyExcept extends Middleware {
    protected $except = [''];
}

class V1 extends Voter {
    protected function voteOnAttribute($attribute, $subject, $token) {
        return true;
    }
}

class V2 extends Voter {
    protected function voteOnAttribute($attribute, $subject, $token) {
        if ($subject) {
            return false;
        }
        return true;
    }
}

class V3 implements VoterInterface {
    public function vote($token, $subject, array $attributes) {
        return self::ACCESS_GRANTED;
    }
}

class V4 implements VoterInterface {
    public function vote($token, $subject, array $attributes) {
        return VoterInterface::ACCESS_DENIED;
    }
}

class V5 extends Voter {
    protected function voteOnAttribute($attribute, $subject, $token) {
    }
}

class V6 extends Voter {
    protected function voteOnAttribute($attribute, $subject, $token) {
        return $this->check($subject);
    }
}

class Req extends FormRequest {
    public function rules() {
        return ['photo' => 'required|file', 'doc' => 'file|max:2000', 'big' => ['file', 'max:9000'], 'name' => 'string'];
    }
}

class Ctl {
    public function store(Request $request) {
        $request->validate(['photo' => 'file']);
        $request->validate(['photo' => 'file|max:100']);
        Validator::make($request->all(), ['doc' => 'file|max:10000']);
        validator($request->all(), ['doc' => 'file']);
    }
}

Gate::define('edit', function ($user) {
    return true;
});
Gate::define('view', function ($user) {
    return $user->isAdmin();
});
Gate::before(function ($user) {
    if ($user->isAdmin()) {
        return true;
    }
    return null;
});
Gate::after(fn ($user) => true);

function cake() {
    Configure::write('debug', true);
    Configure::write('debug', 2);
    Configure::write('debug', false);
    Configure::write('debug', 0);
    Configure::config('debug', 1);
    $on = true;
    Configure::write('debug', $on);
    Configure::write('Debug', true);
}

function mail_transports($h) {
    $t = new \Swift_SmtpTransport('smtp.corp.com', 25);
    $t2 = new \Swift_SmtpTransport('smtp.corp.com', 465, 'ssl');
    $t3 = (new \Swift_SmtpTransport('smtp.corp.com', 587))->setEncryption('tls');
    $t4 = new \Swift_SmtpTransport('localhost', 25);
    $t5 = new \Swift_SmtpTransport($h, 25);
    $mail = new \PHPMailer\PHPMailer\PHPMailer();
    $mail->Host = 'smtp.corp.com';
    $mail2 = new \PHPMailer\PHPMailer\PHPMailer();
    $mail2->Host = 'smtp.corp.com';
    $mail2->SMTPSecure = 'tls';
    $mail3 = new \PHPMailer\PHPMailer\PHPMailer();
    $mail3->Host = 'smtp.corp.com';
    $mail3->SMTPSecure = '';
}

function fixation($container, $c) {
    $container->loadFromExtension('security', ['session_fixation_strategy' => 'none']);
    $container->loadFromExtension('security', ['session_fixation_strategy' => 'migrate']);
    $c->extension('security', ['session_fixation_strategy' => 'NONE']);
    $container->prependExtensionConfig('security', ['firewalls' => [], 'session_fixation_strategy' => 'none']);
    $container->loadFromExtension('framework', ['csrf_protection' => false]);
    $container->prependExtensionConfig('framework', ['csrf_protection' => false]);
}
"####;

const PROBE_SALT_PHP: &str = r####"<?php
function hashed($p) {
    $opts = ['cost' => 12, 'salt' => 'static-salt-value'];
    $legacy = array('salt' => 'other');
    $more = ['SALT' => 'x', "salt" => 'y'];
    return password_hash($p, PASSWORD_BCRYPT, $opts);
}
"####;

const PROBE_TEXTS_PHP: &str = r####"<?php
class Account {
    const PASSWORD = 'Xk9Lm2Qp7Rs';
    const DB_PWD = '';
    private $password = 'h7Gq2Lp9Rt';
    private $passwordHint = 'abc';
    public $userPassword = 'password-field';
    private static $pwd = "Zq8Wm3Np";

    function f($u) {
        $password = 'Tr0ub4dor&3';
        $dbPassword = 'k3y9f2a77ab';
        $passwd = "Lm2Qp7Rs4T";
        $myPwd = 'changeme';
        $password = '';
        $password = 'password';
        $password = "x$u";
        $this->password = 'Hy7Kp2Lq9';
        $this->config['password'] = 'Hy7Kp2Lq9';
        self::$pwd = 'Hy7Kp2Lq9';
        $password .= 'Hy7Kp2Lq9';
        static $passwd2 = 'Jk8Ln3Mp';
        $x = 'login.php?password=Hy7Kp2Lq9w&user=x';
        $y = "user=x&pwd=Jk8Ln3Mp";
        $z = 'password=?';
        $w = 'password=%s';
        $v = 'password=changeme';
        $q = 'PASSWD=Lm2Qp7Rs4T';
        $r = 'password=';
        $uri = 'mysql://root:Hy7Kp2Lq9@db.local/app';
        $uri2 = 'https://user:user@host.com';
        $uri3 = 'ftp://anonymous@ftp.example.org';
        $uri4 = 'https://admin:changeme@host.com';
        $uri5 = 'https://u:Hy7Kp2Lq9@my_host/x';
        $uri6 = "scheme://u:Kp9Lq2Hy7@h.com:8080/p?q#f";
        return [$password];
    }
}

function urls($host) {
    $a = 'http://api.example.org/v1';
    $b = 'http://intranet.corp.com/v1';
    $c = 'http://localhost:8080/x';
    $d = 'http://127.0.0.1/x';
    $e = 'https://secure.corp.com';
    $f = 'http://' . $host;
    $g = 'http://';
    $h = 'ftp://files.corp.com/pub';
    $i = 'telnet://router.corp.com';
    $j = 'http://www.w3.org/2000/svg';
    $k = 'HTTP://UPPER.CORP.COM/';
    $l = ' http://padded.corp.com ';
    $m = 'see http://text.corp.com here';
    $n = 'http://intranet/x';
    $o = 'http://intranet/{id}';
    $p = 'http://my_host.corp.com/x';
    $q = "http://double.corp.com/$host";
    $r = "http://double.corp.com/x";
    $s = 'ws://socket.corp.com';
    $t = 'smtp://mail.corp.com';
    $u = 'http://dev.test/x';
    $v = 'http://x.example.com';
    $w = 'http://10.0.2.2/x';
    $x = 'mailto:someone@corp.com';
    $y = 'http://169.254.169.254/latest';
    $z = 'http://schemas.xmlsoap.org/soap/envelope/';
    $aa = 'http://jabber.org/protocol/disco';
    $ab = 'ldap://dir.corp.com';
    $ac = 'http://a.b.c:abc/x';
    $ad = 'http://user@intranet.corp.com/';
    $ae = 'http://1.2.3.4/x';
    $af = 'http://3232235777/x';
    $ag = 'http://svc.default.svc.cluster.local/x';
    $ah = 'http://foo%zz.corp.com/x';
    $ai = 'http://[::1]/x';
    ftp_connect('ftp.corp.com');
    FTP_CONNECT('x');
    ftp_ssl_connect('ftp.corp.com');
    return $a;
}

function queries($db, $id, $name) {
    mysqli_query($db, "SELECT * FROM t WHERE id = $id");
    mysqli_query($db, 'SELECT * FROM t WHERE id = ' . $id);
    mysqli_query($db, 'SELECT * FROM t WHERE id = ' . intval($id));
    mysqli_query($db, 'SELECT * FROM t');
    mysqli_query($db, "SELECT * FROM t WHERE n = '{$name['x']}'");
    $const = 'users';
    mysqli_query($db, "SELECT * FROM $const");
    mysqli_query($db, 'SELECT * FROM ' . $const);
    mysql_query("SELECT $id");
    pg_query("SELECT $id");
    pg_query($db, "SELECT $id");
    pg_query($db, "SELECT $id", 3);
    $pdo = new PDO('sqlite::memory:');
    $pdo->query("SELECT $id");
    $pdo->exec('DELETE FROM t WHERE id = ' . $id);
    $pdo->prepare("SELECT $id");
    $pdo->prepare('SELECT ?');
    $m = new mysqli('h', 'u', 'p', 'd');
    $m->query("SELECT $id");
    $m->real_query('SELECT ' . $id);
    $m->prepare("SELECT $id");
    $other->query("SELECT $id");
    (new PDO('x'))->query("SELECT $id");
    $query = "SELECT $id";
    mysqli_query($db, $query);
    mysqli_query($db, 'a' . 'b' . 1 . true);
    mysqli_query($db, 'a' . <<<SQL
        x
        SQL);
}
"####;

const PROBE_WP_CONFIG_PHP: &str = r####"<?php
define('WP_DEBUG', true);
define('WP_DEBUG_LOG', true);
define('FORCE_SSL_ADMIN', false);
define('FORCE_SSL_LOGIN', 0);
define('FORCE_SSL_ADMIN', true);
define('wp_debug', 1);
"####;
