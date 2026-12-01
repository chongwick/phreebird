// source: corpus/issues/23723.md
<?php
class E { function __toString(){ $GLOBALS['s'] = []; return "aaa"; } }
$s = [ new E() ];
for ($i=0;$i<3000;$i) $s[] = "aaa$i";
$GLOBALS['s'] =& $s;
preg_replace('/a/', 'b', $s);
