// source: corpus/issues/24373.md (3 blocks)

// --- block 0: block_0.php ---
<?php
class D {
    public function __serialize(): array { return []; }
    public function __destruct() {
        $o = new stdClass();
        $GLOBALS['inner'] = serialize([$o, $o]);
    }
}
class Outer {
    public function __serialize(): array { return ["d" => new D()];
}
serialize([new Outer(), new stdClass()]);
echo $GLOBALS['inner'], "\n";

// --- block 1: block_1.php ---
<?php
class D {
    public function __serialize(): array { return []; }
    public function __destruct() {
        $a = [];
        for ($i = 0; $i < 2000; $i++) { $o = new stdClass(); $a[] = $o; $a[] = $o; }
        serialize($a);
    }
}
class Outer {
    public function __serialize(): array { return ["d" => new D()];
}
$shared = [];
for ($i = 0; $i < 200; $i++) { $shared[] = new stdClass(); }
$list = [new Outer()];
foreach ($shared as $o) { $list[] = $o; $list[] = $o; }
serialize($list);
echo "survived\n";

// --- block 2: block_2.php ---
<?php
class D {
    public $self;
    public function __destruct() {
        $a = [];
        for ($i = 0; $i < 6000; $i++) { $o = new stdClass(); $a[] =
        serialize($a);
    }
}
$shared = [];
for ($i = 0; $i < 30000; $i++) { $shared[] = new stdClass(); }
$list = [];
foreach ($shared as $o) { $list[] = $o; $list[] = $o; }
gc_collect_cycles();
$d = new D(); $d->self = $d; unset($d);
serialize($list);
echo "survived\n";
