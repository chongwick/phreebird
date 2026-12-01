// source: corpus/issues/25722.md
<?php
try{$p=new PharData("/tmp/aaa.tar");}catch(Throwable $e){}
$_=&$p;
try{$q=new PharData("/tmp/aaa.tar");}catch(Throwable $e){}
$r=&$q;
