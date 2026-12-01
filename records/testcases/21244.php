// source: corpus/issues/21244.md
<?php
#[AllowDynamicProperties]
class A
{
    public    $a = 1;
    protected $b = 2;
    private   $c = 3;

    public    $empty;
    public    $init = 1;

    function __toString()
    {
        return 'obj(' . get_class($this) . ')';
    }

    static function test($oc, $props)
    {
        echo '===' . __CLASS__ . "===\n";
        foreach($props as $p2) {
            echo $oc, '::$' , $p2, "\n";
            var_dump(property_exists($oc, $p2));
        }
    }
}
class Test extends _ZendTestClass {
}
class B extends A {
    function print42() {
        echo "forty two\n";
    }
}
$oA = new A;
$string = "string12345";
$offset = -0x100000000 + 2;
$obj = new Test;
$obj->classProp = new stdClass;
$test = clone new Test;
$test->foo = 42;
$dom = Dom\XMLDocument::createFromString(<<<XML
    <!DOCTYPE foo [
    <!ENTITY foo "bar">
    ]>
    <foo>&foo;</foo>
    XML);
$ref = $dom->documentElement->firstChild;
$b = new B;
$nan = fdiv(0, 0);
$testClass = TestClass::createInstance();
$db = new PDO('sqlite::memory:');
$attr = new DOMAttr("attribute", "my value");
var_dump($test['tag'] === $tag);
define("MIN_64Bit", -9223372036854775807 - 1);
$arr = [1 => [1 => 42]];
$ao = new MyArrayObject3($arr);
var_dump(isset($ao[0][1]));
ob_start();
$cfg = <<<EOT
[global]
error_log = {{FILE:LOG}}
[unconfined]
listen = {{ADDR}}
pm = dynamic
pm.max_children = 5
pm.start_servers = 2
pm.min_spare_servers = 1
pm.max_spare_servers = 3
EOT;
