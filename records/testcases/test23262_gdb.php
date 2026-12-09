<?php
error_reporting(0);

class InvalidEofStream {
    public $context;
    public function stream_open($path, $mode, $options, &$openedPath): bool { return true; }
    public function stream_eof() { return []; }
    public function stream_stat(): array { return []; }
    public function url_stat($path, $flags): array|false { return []; }
}

stream_wrapper_register('invalid-eof', InvalidEofStream::class);

$spl = null;
$context = stream_context_create([
    'stream' => [
        'error_mode' => StreamErrorMode::Silent,
        'error_handler' => static function (array $errors) use (&$spl): void {
            $spl = null;
        },
    ],
]);

$spl = new SplFileObject('invalid-eof://input', 'r', false, $context);
$resources = get_resources('stream');
$stream = end($resources);
unset($resources);
@stream_get_meta_data($stream);
exit(0);
