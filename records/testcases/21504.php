// source: corpus/issues/21504.md
<?php

function test($t) {
    echo $t.PHP_EOL;
}

'1234' |> test(...);
