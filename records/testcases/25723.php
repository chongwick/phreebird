// source: corpus/issues/25723.md (3 blocks)

// --- block 0: block_0.php ---
<?php
// idx 277: spl_autoload_unregister('spl_autoload_call') sentinel branch runs
// zend_hash_clean(); the element dtor releases the sole-ref autoloader object
// whose __destruct reenters spl_autoload_unregister() on the bucket currently
// being cleaned -> the entry is destroyed twice: use-after-free of the object
// (zend_objects_store_del) and of the autoloader info struct, which is freed twice.
class A {
    public function autoload($c) {}
    public function __destruct() {
        spl_autoload_unregister([$this, 'autoload']);
    }
}
$a = new A();
spl_autoload_register([$a, 'autoload']);
unset($a);  // spl_autoload_functions hash is now the sole owner
spl_autoload_unregister('spl_autoload_call');  // E_DEPRECATED + zend_hash_clean
echo "survived\n";

// --- block 1: block_1.php ---
$t = str_repeat('x', 15);   // 39 bytes: the size class of the freed object
echo "survived\n";

// --- block 2: block_2.php ---
<?php
// The destructor of the first autoloader removes the second one while the table is being cleaned.
class B {
    public function autoload($c) {}
}
class A {
    public $b;
    public function autoload($c) {}
    public function __destruct() {
        spl_autoload_unregister([$this->b, 'autoload']);
    }
}
$b = new B();
$a = new A();
$a->b = $b;
spl_autoload_register([$a, 'autoload']);
spl_autoload_register([$b, 'autoload']);
unset($a, $b);
error_reporting(E_ALL & ~E_DEPRECATED);
spl_autoload_unregister('spl_autoload_call');
$x = str_repeat('x', 7);   // 31 bytes: the size class of the freed autoloader info struct
$y = str_repeat('y', 7);
echo "survived\n";
