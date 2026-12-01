// source: corpus/issues/22397.md
<?php

class FilterTrigger extends php_user_filter {
    public static $filter = null;

    public function filter($in, $out, &$consumed, bool $closing): int {
        if (self::$filter !== null) {
            $fr = self::$filter;
            self::$filter = null;
            @stream_filter_remove($fr);
        }
        return PSFS_PASS_ON;
    }

    public function onCreate(): bool { return true; }
    public function onClose(): void {}
}

stream_filter_register('filterT', 'FilterTrigger');
$f = fopen('/dev/null', 'r');
FilterTrigger::$filter = stream_filter_append($f, 'filterT', STREAM_FILTER_READ);
fread($f, 4);
@fclose($f);
