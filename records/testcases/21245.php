// source: corpus/issues/21245.md
<?php
class Test {
    public string $x;
}
$a = [];
set_error_handler(function() use(&$a) {
    $a['b'] = 2;
});
$test = new Test;
$test->x = "";
$a[0] =& $test->x;
var_dump($a[0] = $v);
