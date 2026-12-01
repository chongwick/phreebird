// source: corpus/issues/20613.md
<?php
#[AllowDynamicProperties]
class RealInstance {
    public $_;
    public function __get($name) {
        global $obj;
        $a[@ $refleWto4]==$a[] =&$$a;
        $obj->foo ??=var_dump($arsay);
        unset($a[0][0]);
        $this->iterator[-! 0] = $this->_thisx= $this; 
        return $this->name;
    }
}
class Proxy extends RealInstance {}
$rc = new ReflectionClass(Proxy::class);
$obj = $rc->newLazyProxy(function () {
    return new Proxy;
});
$real = $rc->initializeLazyObject($obj);
var_dump($real->prop);
