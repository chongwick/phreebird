// source: corpus/issues/24728.md (4 blocks)

// --- block 0: block_0.php ---
<?php
class Old {
    public function __toString(): string { return "old"; }
    public function __destruct() { $GLOBALS['c'] = null; }
}
class C { public mixed $p; }
$c = new C;
$c->p = new Old;
$c->p .= "tail";

// --- block 1: block_1.php ---
<?php
class Old {
    public function __toString(): string { return "old"; }
    public function __destruct() { unset($GLOBALS['r']); $GLOBALS['holder'] = null; }
}
class C { public mixed $p; }
$holder = new C;
$holder->p = new Old;
$r = &$holder->p;
$r .= "tail";

// --- block 2: block_2.php ---
<?php
class Old {
    public function __toString(): string { return "old"; }
    public function __destruct() { $GLOBALS['c'] = null; }
}
class C { public $p; }
$c = new C;
$c->p = new Old;
$c->p .= "tail";

// --- block 3: block_3.php ---
<?php
class Old { public function __destruct() { $GLOBALS['c'] = null; } }
class C { public $p; }
$c = new C;
$c->p = new Old;
$c->p = "replacement";
