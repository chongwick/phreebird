// source: corpus/issues/23724.md
<?php
class E { function __toString(){ $GLOBALS['rep'] = []; return "b"; } }
$re = []; $rep = [];
for ($i=0;$i<3000;$i++){ $re[]='/a/'; $rep[]="b$i"; }
$rep[1] = new E();
$GLOBALS['rep'] =& $rep;
preg_replace($re, $rep, 'aaaa');
