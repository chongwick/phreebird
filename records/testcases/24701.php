// source: corpus/issues/24701.md (4 blocks)

// --- block 0: E.php ---
<?php
namespace Repro\Domain;
enum StorageNameEnum: string { case A = 'a'; }

// --- block 1: T.php ---
<?php
namespace Repro\Export;
use Repro\Domain\StorageNameEnum;
trait CreatorTrait { protected const StorageNameEnum STORAGE = StorageNameEnum::A; }

// --- block 2: A.php ---
<?php
namespace Repro\Export;
class FirstCreator { use CreatorTrait; }

// --- block 3: preload.php ---
<?php
foreach (['E', 'T', 'A'] as $f) { opcache_compile_file(__DIR__ . "/$f.php"); }
