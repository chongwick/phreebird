// source: corpus/issues/20872.md
<?php
class A {
    public $_;
    public function __get($n) {
        global $obj;
        unserialize(serialize($GLOBALS))[$k] = $obj->f ??= $r =& $this->b - $$c = new SplFixedArray(0);
    }
    function __destruct() {
        var_dump($obj->$name);
        return $this->x;
    }
}
class B extends A {}
$rc = new ReflectionClass(B::class);
$obj = $rc->newLazyProxy(function () { echo "i"; return new A; });
$r = $rc->initializeLazyObject($obj);
var_dump($r->p);
