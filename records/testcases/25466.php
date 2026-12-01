// source: corpus/issues/25466.md (2 blocks)

// --- block 0: block_0.php ---
<?php
class Evil {
    public function __toString() {
        global $arr;
        $arr = null; // drops the only reference to the search array
        return 'replacement';
    }
}

$arr = [];
for ($i = 0; $i < 50; $i++) {
    $arr["needle$i"] = "val$i";
}

var_dump(str_replace($arr, new Evil(), 'some subject needle0 needle1 needle2 text'));

// --- block 1: block_1.php ---
<?php
class Evil {
    public function __toString() {
        global $regex;
        $regex = null;
        return 'needle';
    }
}

$regex = '/' . str_repeat('a', 64) . 'needle' . str_repeat('b', 64) . '/';
var_dump(preg_match($regex, new Evil()));
