//! SonarQube's PHPUnit, WordPress and include rules on the probe files
//! SonarQube 26.7 was run on (ADR-0042), analyzed together as a project: for
//! each key, the lines it reported in each probe, which the rule under that
//! key must report, no more and no fewer. SonarQube reports the WordPress
//! rules' file-level issues without a line; sonda puts them on the file's
//! first statement. Like the scans, it leaves out `vendor/`: both skip it by
//! default.

use crate::analysis::{analyze, php_project_rules};
use crate::config::Config;
use crate::lang::Lang;
use crate::rules::RuleSet;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

#[test]
fn php_project_probes() {
    let cfg = Config::default();
    let set = RuleSet::new(&cfg.rules).unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut files: Vec<_> = PROBES
        .iter()
        .map(|(path, src)| analyze(path, Lang::Php, src, None, &set, &cfg, deadline).unwrap())
        .collect();
    php_project_rules(&mut files, &set);
    let mut found: BTreeMap<(&str, &str), Vec<usize>> = BTreeMap::new();
    for f in &files {
        for i in &f.issues {
            if let Some((key, _)) = KEYS.iter().find(|(_, rule)| *rule == i.rule) {
                found
                    .entry((f.path.as_str(), key))
                    .or_default()
                    .push(i.line);
            }
        }
    }
    for lines in found.values_mut() {
        lines.sort_unstable();
        lines.dedup();
    }
    let want: BTreeMap<(&str, &str), Vec<usize>> = EXPECTED
        .iter()
        .map(|(path, key, lines)| ((*path, *key), lines.to_vec()))
        .collect();
    assert_eq!(found, want);
}

/// SonarQube's keys and the rules that answer to them.
const KEYS: &[(&str, &str)] = &[
    ("S1607", "php/test-skipped-without-reason"),
    ("S2187", "php/test-class-without-tests"),
    ("S2699", "php/test-without-assertion"),
    ("S3360", "php/test-class-name"),
    ("S3415", "php/assertion-argument-order"),
    ("S5779", "php/assertion-in-try-catch"),
    ("S5785", "php/assert-true-comparison"),
    ("S5863", "php/assertion-compares-to-self"),
    ("S4833", "php/include-instead-of-use"),
    ("S6341", "php/wordpress-file-editor"),
    ("S6343", "php/wordpress-auto-update-disabled"),
    ("S6345", "php/wordpress-external-requests"),
    ("S6346", "php/wordpress-db-repair"),
    ("S6347", "php/wordpress-late-config"),
    ("S6348", "php/wordpress-unfiltered-html"),
    ("S6349", "php/wordpress-option-typo"),
];

const EXPECTED: &[(&str, &str, &[usize])] = &[
    (
        "src/b6/inc/includer.php",
        "S4833",
        &[
            2, 3, 4, 5, 6, 7, 9, 10, 11, 12, 13, 14, 15, 19, 20, 21, 26, 30,
        ],
    ),
    ("src/b6/inc/laravel_then_drupal.php", "S4833", &[4]),
    ("src/b6/unit/Checks.php", "S2187", &[14, 22, 30]),
    ("src/b6/unit/Checks.php", "S3360", &[6, 22, 26, 34]),
    ("src/b6/unit/MainTests.php", "S1607", &[11]),
    ("src/b6/unit/MainTests.php", "S2699", &[21]),
    ("src/b6/unit/MainTests.php", "S3415", &[12]),
    ("src/b6/unit/MainTests.php", "S5779", &[16]),
    ("src/b6/unit/MainTests.php", "S5785", &[13]),
    ("src/b6/unit/MainTests.php", "S5863", &[14]),
    ("src/b6/wp1/wp-config.php", "S6343", &[5, 6, 7, 9]),
    ("src/b6/wp1/wp-config.php", "S6345", &[11, 12]),
    (
        "src/b6/wp1/wp-config.php",
        "S6346",
        &[13, 14, 15, 24, 25, 26, 27],
    ),
    ("src/b6/wp1/wp-config.php", "S6347", &[38, 39]),
    ("src/b6/wp1/wp-config.php", "S6348", &[17]),
    (
        "src/b6/wp1/wp-config.php",
        "S6349",
        &[6, 8, 9, 18, 19, 20, 21, 30, 31, 32, 35],
    ),
    ("src/b6/wp2/wp-config.php", "S6341", &[1]),
    ("src/b6/wp2/wp-config.php", "S6345", &[1]),
    ("src/b6/wp2/wp-config.php", "S6347", &[4]),
    ("src/b6/wp2/wp-config.php", "S6348", &[1]),
    ("src/b6/wp3/wp-config.php", "S6343", &[2]),
    ("src/b6/wp4/wp-config.php", "S6345", &[6]),
    ("src/b6/wp4/wp-config.php", "S6347", &[11]),
    ("src/b6/wp5/wp-config.php", "S6343", &[6, 7, 8]),
    ("src/b6/wp5/wp-config.php", "S6345", &[4]),
    ("src/b6/wp5/wp-config.php", "S6348", &[5]),
    ("tests/b6/AssertTest.php", "S1607", &[262]),
    ("tests/b6/AssertTest.php", "S2187", &[323]),
    (
        "tests/b6/AssertTest.php",
        "S2699",
        &[153, 205, 228, 234, 240, 255, 286, 291, 301, 317],
    ),
    ("tests/b6/AssertTest.php", "S3360", &[323]),
    (
        "tests/b6/AssertTest.php",
        "S3415",
        &[14, 16, 17, 18, 19, 21, 22, 23, 25, 30, 32, 33],
    ),
    (
        "tests/b6/AssertTest.php",
        "S5779",
        &[89, 91, 101, 117, 131, 136],
    ),
    (
        "tests/b6/AssertTest.php",
        "S5785",
        &[47, 48, 49, 50, 51, 53, 54, 55, 60, 61, 62, 64],
    ),
    ("tests/b6/AssertTest.php", "S5863", &[71, 72, 83]),
    ("tests/b6/ChildTest.php", "S1607", &[8, 22, 57]),
    ("tests/b6/ChildTest.php", "S2187", &[26, 33]),
    ("tests/b6/ChildTest.php", "S2699", &[16]),
    ("tests/b6/ChildTest.php", "S3360", &[26, 33]),
];

const PROBES: &[(&str, &str)] = &[
    ("src/b6/inc/HasClass.php", PROBE_INC_HASCLASS_PHP),
    ("src/b6/inc/NoNamespace.php", PROBE_INC_NONAMESPACE_PHP),
    ("src/b6/inc/OnlyEnum.php", PROBE_INC_ONLYENUM_PHP),
    ("src/b6/inc/OnlyFunctions.php", PROBE_INC_ONLYFUNCTIONS_PHP),
    ("src/b6/inc/OnlyInterface.php", PROBE_INC_ONLYINTERFACE_PHP),
    ("src/b6/inc/OnlyTrait.php", PROBE_INC_ONLYTRAIT_PHP),
    ("src/b6/inc/ScriptHandler.php", PROBE_INC_SCRIPTHANDLER_PHP),
    ("src/b6/inc/autoload.php", PROBE_INC_AUTOLOAD_PHP),
    ("src/b6/inc/includer.php", PROBE_INC_INCLUDER_PHP),
    ("src/b6/inc/laravel.php", PROBE_INC_LARAVEL_PHP),
    (
        "src/b6/inc/laravel_then_drupal.php",
        PROBE_INC_LARAVEL_THEN_DRUPAL_PHP,
    ),
    ("src/b6/inc/sub/Deep.php", PROBE_INC_SUB_DEEP_PHP),
    ("src/b6/inc/wp.php", PROBE_INC_WP_PHP),
    ("src/b6/unit/Checks.php", PROBE_UNIT_CHECKS_PHP),
    ("src/b6/unit/MainTests.php", PROBE_UNIT_MAINTESTS_PHP),
    ("src/b6/wp-config-sample.php", PROBE_WP_CONFIG_SAMPLE_PHP),
    ("src/b6/wp1/wp-config.php", PROBE_WP1_WP_CONFIG_PHP),
    ("src/b6/wp2/wp-config.php", PROBE_WP2_WP_CONFIG_PHP),
    ("src/b6/wp3/wp-config.php", PROBE_WP3_WP_CONFIG_PHP),
    ("src/b6/wp4/wp-config.php", PROBE_WP4_WP_CONFIG_PHP),
    ("src/b6/wp5/wp-config.php", PROBE_WP5_WP_CONFIG_PHP),
    ("tests/b6/AssertTest.php", PROBE_ASSERTTEST_PHP),
    ("tests/b6/BaseCase.php", PROBE_BASECASE_PHP),
    ("tests/b6/ChildTest.php", PROBE_CHILDTEST_PHP),
    ("tests/b6/IncludesTest.php", PROBE_INCLUDESTEST_PHP),
];

const PROBE_INC_HASCLASS_PHP: &str = r####"<?php
namespace P;
class HasClass
{
}
"####;

const PROBE_INC_NONAMESPACE_PHP: &str = r####"<?php
class GlobalClass
{
}
"####;

const PROBE_INC_ONLYENUM_PHP: &str = r####"<?php
enum OnlyEnum
{
}
"####;

const PROBE_INC_ONLYFUNCTIONS_PHP: &str = r####"<?php
function only_function()
{
}
"####;

const PROBE_INC_ONLYINTERFACE_PHP: &str = r####"<?php
interface OnlyInterface
{
}
"####;

const PROBE_INC_ONLYTRAIT_PHP: &str = r####"<?php
trait OnlyTrait
{
}
"####;

const PROBE_INC_SCRIPTHANDLER_PHP: &str = r####"<?php
require 'HasClass.php';
"####;

const PROBE_INC_AUTOLOAD_PHP: &str = r####"<?php
require 'HasClass.php';
"####;

const PROBE_INC_INCLUDER_PHP: &str = r####"<?php
require 'HasClass.php';
require_once 'HasClass.php';
include 'HasClass.php';
include_once 'HasClass.php';
REQUIRE 'HasClass.php';
require('HasClass.php');
require 'OnlyFunctions.php';
require 'OnlyTrait.php';
require 'OnlyInterface.php';
require 'OnlyEnum.php';
require 'NoNamespace.php';
require 'sub/Deep.php';
require './sub/Deep.php';
require 'sub/../HasClass.php';
require __DIR__ . '/HasClass.php';
$x = require 'HasClass.php';
require 'Missing.php';
require "HasClass.php";
require '../../b6/inc/HasClass.php';
require '../../../tests/b6/BaseCase.php';
require 'vendor/autoload.php';
require("vendor/autoload.php");
require 'HasClass.txt';
if (true) {
    require 'HasClass.php';
}
function load()
{
    require 'HasClass.php';
}
"####;

const PROBE_INC_LARAVEL_PHP: &str = r####"<?php
use Illuminate\Support\Str;
require 'HasClass.php';
"####;

const PROBE_INC_LARAVEL_THEN_DRUPAL_PHP: &str = r####"<?php
use Illuminate\Support\Str;
use Drupal\Core\Thing;
require 'HasClass.php';
"####;

const PROBE_INC_SUB_DEEP_PHP: &str = r####"<?php
class DeepClass
{
}
"####;

const PROBE_INC_WP_PHP: &str = r####"<?php
require 'HasClass.php';
require_once ABSPATH . 'wp-load.php';
"####;

const PROBE_UNIT_CHECKS_PHP: &str = r####"<?php
namespace Probe\Main;

use PHPUnit\Framework\TestCase;

class CartChecks extends TestCase
{
    public function testA()
    {
        $this->assertTrue(true);
    }
}

class CartTest extends TestCase
{
}

abstract class AbstractChecks extends TestCase
{
}

class OldStyle extends \PHPUnit_Framework_TestCase
{
}

class Deep extends CartChecks
{
}

class carttest extends TestCase
{
}

class MoreChecks extends \Probe\Tests\BaseCase
{
}

class Plain
{
}
"####;

const PROBE_UNIT_MAINTESTS_PHP: &str = r####"<?php
namespace Probe\Main;

use PHPUnit\Framework\TestCase;

class MainTest extends TestCase
{
    public function testAll()
    {
        $a = f();
        $this->markTestSkipped();
        $this->assertEquals($a, 42);
        $this->assertTrue($a === 1);
        $this->assertSame($a, $a);
        try {
            $this->assertTrue(f());
        } catch (\Exception $e) {
        }
    }

    public function testNothing()
    {
        f();
    }
}
"####;

const PROBE_WP_CONFIG_SAMPLE_PHP: &str = r####"<?php
define('WP_ALLOW_REPAIR', true);
define('WP_DEBUGG', true);
"####;

const PROBE_WP1_WP_CONFIG_PHP: &str = r####"<?php
define('DB_NAME', 'site');
define('DISALLOW_FILE_EDIT', false);
define('DISALLOW_FILE_MODS', false);
define('AUTOMATIC_UPDATER_DISABLED', true);
define('automatic_updater_disabled', true);
define('WP_AUTO_UPDATE_CORE', false);
define('wp_auto_update_core', false);
define('wp_auto_update_core', true);
define('WP_AUTO_UPDATE_CORE', 'minor');
define('WP_HTTP_BLOCK_EXTERNAL', false);
define('WP_HTTP_BLOCK_EXTERNAL', 0);
define('WP_ALLOW_REPAIR', true);
define('WP_ALLOW_REPAIR', 1);
define('WP_ALLOW_REPAIR', 'yes');
define('WP_ALLOW_REPAIR', false);
define('DISALLOW_UNFILTERED_HTML', false);
define('WP_DEBUGG', true);
define('wp_debug', true);
define('WP_DEBUG_LOGS', true);
define("DB_NAMES", 'x');
define('MY_PLUGIN_OPTION', 1);
define('WP_DEBUG', true);
\define('WP_ALLOW_REPAIR', true);
define(constant_name: 'WP_ALLOW_REPAIR', value: true);
define(value: true, constant_name: 'WP_ALLOW_REPAIR');
DEFINE('WP_ALLOW_REPAIR', true);
define('WP_ALLOW_REPAIR');
define($name, true);
define('WPLANGG', 'en');
define('DB_USERS', 'x');
define('WP_HOMEE', 'x');
define('AB', 'x');
if (true) {
    define('WP_CACHEE', true);
}
require_once ABSPATH . 'wp-settings.php';
define('WP_POST_REVISIONS', 3);
define('DISALLOW_FILE_EDIT', true);
"####;

const PROBE_WP2_WP_CONFIG_PHP: &str = r####"<?php
$table_prefix = 'wp_';
require_once(ABSPATH . 'WP-SETTINGS.PHP');
define('WP_POST_REVISIONS', 3);
"####;

const PROBE_WP3_WP_CONFIG_PHP: &str = r####"<?php
define('DISALLOW_FILE_MODS', true);
define('WP_HTTP_BLOCK_EXTERNAL', true);
define('DISALLOW_UNFILTERED_HTML', true);
require_once __DIR__ . '/wp-settings.php';
define('WP_POST_REVISIONS', 3);
require_once 'wp-settings.php';
define('WP_POST_REVISIONS', 4);
"####;

const PROBE_WP4_WP_CONFIG_PHP: &str = r####"<?php
define('DISALLOW_FILE_EDIT', true);
define('DISALLOW_FILE_EDIT', false);
define('DISALLOW_FILE_MODS');
define('WP_HTTP_BLOCK_EXTERNAL', true);
define('WP_HTTP_BLOCK_EXTERNAL', false);
define('disallow_unfiltered_html', 'false');
require ABSPATH . 'wp-settings.php';
define('WP_DEBUG', false);
require_once ABSPATH . 'x' . 'wp-settings.php';
define('WP_DEBUG', true);
"####;

const PROBE_WP5_WP_CONFIG_PHP: &str = r####"<?php
define('DISALLOW_FILE_EDIT', true);
define('DISALLOW_FILE_MODS', false);
define('WP_HTTP_BLOCK_EXTERNAL', null);
define('DISALLOW_UNFILTERED_HTML', '');
define('WP_AUTO_UPDATE_CORE', '0');
define('WP_AUTO_UPDATE_CORE', null);
define('DISALLOW_FILE_MODS', 'no');
"####;

const PROBE_ASSERTTEST_PHP: &str = r####"<?php
namespace Probe\Tests;

use PHPUnit\Framework\TestCase;
use PHPUnit\Framework\ExpectationFailedException;

class AssertTest extends TestCase
{
    private $x;

    public function testOrder($param)
    {
        $value = compute();
        $this->assertEquals($value, 42);
        $this->assertEquals(42, $value);
        $this->assertSame($value, 'text');
        $this->assertSame($value, "t $value");
        $this->assertSame($value, null);
        $this->assertSame($value, true);
        $this->assertSame($value, -1);
        $this->assertSame($value, Foo::class);
        $this->assertSame($value, $param);
        $this->assertSame($value, $param['k']);
        $lit = 'fixed';
        $this->assertSame($value, $lit);
        $this->assertSame('a', 'b');
        $this->assertSame($param, $value);
        $this->assertSame(expected: $value, actual: 5);
        $this->assertTrue($value, 5);
        $this->assertCount($value, 3);
        $this->assertSame($value, PHP_EOL);
        $this->assertSame($value, 1.5);
        self::assertEquals($value, 7);
        $this->assertSame(Foo::class, Bar::class);
        $this->assertSame($value, <<<EOT
heredoc
EOT);
        $this->assertSame($value, <<<'EOT'
nowdoc
EOT);
    }

    public function testBooleans()
    {
        $a = f();
        $b = g();
        $this->assertTrue($a === $b);
        $this->assertTrue($a == $b);
        $this->assertTrue($a != null);
        $this->assertFalse($a !== $b);
        $this->assertTrue(!($a == $b));
        $this->assertTrue($a <> $b);
        $this->assertTrue(($a === true));
        $this->assertTrue($a === true);
        $this->assertFalse(false == $a);
        $this->assertTrue($a > $b);
        $this->assertTrue($a);
        $this->assertTrue(!$a);
        $this->assertNotTrue($a === $b);
        self::assertTrue($a === $b);
        static::assertFalse($a == null);
        assertTrue($a === $b);
        $this->assertTrue(condition: $a === $b);
        $this->assertTrue(!!($a === $b));
    }

    public function testSelf()
    {
        $a = f();
        $b = g();
        $this->assertSame($a, $a);
        $this->assertEquals($a, $a);
        $this->assertTrue($a, $a);
        $this->assertSame($this, $this);
        $this->assertSame($this->x, $this->x);
        $this->assertSame(self::X, self::X);
        $this->assertSame(FOO, FOO);
        $this->assertSame(f(), f());
        $this->assertSame($a[0], $a[0]);
        $this->assertSame($a, $b);
        $this->assertSame($GLOBALS, $GLOBALS);
        $this->assertSame($_GET, $_GET);
        $this->assertSame(actual: $a, expected: $a);
    }

    public function testTry()
    {
        try {
            $this->assertTrue(f());
            $x = function () {
                $this->assertTrue(true);
            };
        } catch (\Exception $e) {
        }
        try {
            $this->assertTrue(f());
        } catch (\Exception $e2) {
            log($e2);
        }
        try {
            $this->assertTrue(f());
        } catch (ExpectationFailedException $e3) {
        }
        try {
            $this->assertTrue(f());
        } catch (Exception $e4) {
        }
        try {
            $this->assertTrue(f());
        } catch (\RuntimeException $e5) {
        }
        try {
            $this->assertTrue(f());
        } catch (\Throwable $t) {
        }
        try {
            $this->assertTrue(f());
        } catch (\Exception) {
        }
        try {
            f();
            $this->fail('x');
        } catch (\Exception $e6) {
        }
        try {
            $this->assertTrue(f());
        } catch (\PHPUnit\Framework\AssertionFailedError $e7) {
        }
        $e7 = 1;
        try {
            $this->assertTrue(f());
        } catch (\RuntimeException | \Exception $e8) {
        }
        try {
            try {
                $this->assertSame(1, f());
            } catch (\Exception $e9) {
            }
        } catch (\Exception $e10) {
        }
    }

    public function helperWithAssert()
    {
        $this->assertTrue(true);
    }

    public function testCallsHelper()
    {
        $this->helperWithAssert();
    }

    public function testCallsOtherHelper()
    {
        $this->otherHelper();
    }

    private function otherHelper()
    {
        $y = 1;
    }

    public function testDynamic()
    {
        $m = 'x';
        $this->$m();
    }

    public function testVerify()
    {
        verifyThat(1);
    }

    public function testNamedTest()
    {
        runTestThing();
    }

    public function testExpectException()
    {
        $this->expectException(\Exception::class);
        f();
    }

    /** @expectedException \Exception */
    public function testAnnotated()
    {
        f();
    }

    /**
     * @doesNotPerformAssertions
     */
    public function testNoAssert()
    {
        f();
    }

    #[DoesNotPerformAssertions]
    public function testAttribute()
    {
        f();
    }

    public function testNothing()
    {
        f();
    }

    public function testNew()
    {
        new TestHelper();
    }

    public function testNewDynamic()
    {
        new $c();
    }

    public function testClosureAssert()
    {
        array_map(function () {
            $this->assertTrue(true);
        }, []);
    }

    /** @test */
    public function annotated()
    {
        f();
    }

    /** @testdox does things */
    public function documented()
    {
        f();
    }

    #[\PHPUnit\Framework\Attributes\Test]
    public function attributed()
    {
        f();
    }

    protected function testProtected()
    {
        f();
    }

    public function TestUpper()
    {
        f();
    }

    public static function testStatic()
    {
        f();
    }

    public function testSkipped()
    {
        $this->markTestSkipped();
    }

    public function testAddCount()
    {
        $this->addToAssertionCount(1);
    }

    public function testStaticHelper()
    {
        self::staticHelper();
    }

    public static function staticHelper()
    {
        self::assertTrue(true);
    }

    public function testOtherObject()
    {
        $other = new Foo();
        $other->helperWithAssert();
    }

    public function testParentHelper()
    {
        parent::setUp();
    }

    public function testRecursive()
    {
        $this->recurse();
    }

    private function recurse()
    {
        $this->recurse();
    }

    public function testFunctionCall()
    {
        \Probe\checkSomething();
    }

    public function testAnonymousClass()
    {
        $o = new class {
            public function testInner()
            {
                f();
            }
        };
        $this->assertTrue(true);
    }

    public function testInheritedHelper()
    {
        $this->inheritedHelper();
    }
}

class HelperBase extends TestCase
{
    public function inheritedHelper()
    {
        $this->assertTrue(true);
    }
}

class HelperChildTest extends HelperBase
{
    public function testUsesParentHelper()
    {
        $this->inheritedHelper();
    }
}
"####;

const PROBE_BASECASE_PHP: &str = r####"<?php
namespace Probe\Tests;

use PHPUnit\Framework\TestCase;

abstract class BaseCase extends TestCase
{
    public function testInherited()
    {
        $this->assertTrue(true);
    }
}

abstract class EmptyBase extends TestCase
{
}

interface Marker
{
}
"####;

const PROBE_CHILDTEST_PHP: &str = r####"<?php
namespace Probe\Tests;

class ChildTest extends BaseCase
{
    public function testA()
    {
        $this->markTestSkipped();
    }

    public function testB()
    {
        $this->markTestIncomplete('waiting for #12');
    }

    public function testC()
    {
    }

    public function setUp(): void
    {
        self::markTestIncomplete();
    }
}

class Child2 extends EmptyBase
{
    public function helper()
    {
    }
}

class Child3 extends EmptyBase implements Marker
{
}

class NotATest
{
    public function testX()
    {
        $this->markTestSkipped();
    }
}

class Unknown extends \Some\Vendor\Base
{
    public function testY()
    {
        markTestSkipped();
    }
}

class OldStyleTest extends \PHPUnit_Framework_TestCase
{
    public function testZ()
    {
        $this->markTestSkipped();
    }
}
"####;

const PROBE_INCLUDESTEST_PHP: &str = r####"<?php
require '../../src/b6/inc/HasClass.php';
require 'BaseCase.php';
"####;
