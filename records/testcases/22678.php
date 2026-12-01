// source: corpus/issues/22678.md
<?php
class Evil {
    public $arr_ref;
    function __toString() {
        // Called by the SORT_STRING comparator. Free the array being sorted.
        if ($this->arr_ref !== null) {
            foreach (array_keys($GLOBALS['a']) as $k) unset($GLOBALS['a'][$k]);
            $GLOBALS['a'] = [];         // drop the array (aliased to $a by reference)
            gc_collect_cycles();
        }
        return "x";
    }
}
$a = [];
for ($i = 0; $i < 10; $i++) { $o = new Evil(); $o->arr_ref = true; $a[] = $o; }
$GLOBALS['a'] = &$a;
array_multisort($a, SORT_STRING);        // comparator frees $a mid-sort
echo "done\n";
