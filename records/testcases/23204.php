// source: corpus/issues/23204.md
<?php
class Crash implements Stringable {
    public function __toString(): string {
        global $a;
        $a = null;
        return "X";
    }
}

$a = [new Crash, 2, 3, 4];
implode(",", $a);
