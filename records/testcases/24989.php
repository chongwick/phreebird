// source: corpus/issues/24989.md
<?php
class D { function __destruct() { gc_collect_cycles(); } }
foreach (range(1, 2) as $v) {
    $x = [new D, throw new Exception];
}
