// source: corpus/issues/23264.md (2 blocks)

// --- block 0: block_0.php ---
<?php

class OversizedReadForLegacyHandler
{
    public $context;

    public function stream_open($path, $mode, $options, &$openedPath): bool
    {
        return true;
    }

    public function stream_read(int $count): string
    {
        return str_repeat('A', $count + 1);
    }

    public function stream_eof(): bool
    {
        return false;
    }

    public function stream_stat(): array
    {
        return [];
    }
}

stream_wrapper_register('legacy-handler-uaf', OversizedReadForLegacyHandler::class);

$context = stream_context_create(['stream' => ['error_mode' => StreamErrorMode::Error]]);
$stream = fopen('legacy-handler-uaf://input', 'r', false, $context);
unset($context);

set_error_handler(static function (int $severity, string $message) use (&$stream): bool {
    fclose($stream);
    return true;
});

var_dump(fread($stream, 1));

// --- block 1: block_1.php ---
<?php

class OversizedReadForLegacyHandler
{
    public $context;

    public function stream_open($path, $mode, $options, &$openedPath): bool
    {
        return true;
    }

    public function stream_read(int $count): string
    {
        return str_repeat('A', $count + 1);
    }

    public function stream_eof(): bool
    {
        return false;
    }

    public function stream_stat(): array
    {
        return [];
    }
}

stream_wrapper_register('legacy-handler-uaf', OversizedReadForLegacyHandler::class);

$context = stream_context_create(['stream' => ['error_mode' => StreamErrorMode::Error]]);
$stream = fopen('legacy-handler-uaf://input', 'r', false, $context);
unset($context);

$replacement = null;
set_error_handler(static function (int $severity, string $message) use (&$stream, &$replacement): bool {
    fclose($stream);
    $replacement = stream_context_create([
        'stream' => [
            'error_mode' => StreamErrorMode::Silent,
            'error_handler' => static function (array $errors): void {
                echo "replacement handler: {$errors[0]->code->name}\n";
            },
        ],
    ]);
    return true;
});

var_dump(fread($stream, 1));
