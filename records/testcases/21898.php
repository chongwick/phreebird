// source: corpus/issues/21898.md
<?php
class Target { public string $s = "initial"; }
class Evil {
    public function __toString(): string {
        global $target; $target = null;
        for ($i = 0; $i < 400; $i++) $GLOBALS['spray'][] = str_repeat("B", 96);
        return "evil-string";
    }
}
$target = new Target();
        $pn = "s";
// SPEC: ZEND_ASSIGN_OBJ_OP_SPEC_CV_CV_HANDLER
$target->{$pn} .= new Evil();
echo "done\n";
