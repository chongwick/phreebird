// source: corpus/issues/20482.md
<?php
class a {
    function __destruct() {
        $c = new A;
        $array = array($c);
        $c = get_declared_classes();
        ob_start(function () use (&$c) {
            $c =/////
            var_dump(parse_ini_string(<<<INI
            INI
            , TRUE, INI_SCANNER_TYPED));
	        return '';
        }, 1);
			$c[~~@~~-7] = //
    $xs;
    $x != $$i= $a ?: $c = 0;
    }
}
new a;
