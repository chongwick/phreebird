// source: corpus/issues/24532.md
<?php

class Reenter
{
    public function __destruct()
    {
        @unserialize('a:1:{i:0;');
    }
}

$count = 1015;
$payload = 'a:' . ($count + 3) . ':{';

for ($i = 0; $i < $count; $i++) {
    $payload .= "i:$i;i:$i;";
}

$payload .= 'i:88888;i:7;i:99999;O:7:"Reenter":0:{}i:99999;i:42;}';

@unserialize($payload);
echo "done\n";
