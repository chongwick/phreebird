// source: corpus/issues/23385.md
<?php

class Evil {
    public function __serialize(): array {
        global $dll;
        unset($dll[0]); // frees the current element while var.c:991 iterates its array
        return [];
    }
}
$dll = new SplDoublyLinkedList();
$dll->push([new Evil(), "pad1", "pad2"]);
$dll->push("victim");
echo $dll->serialize(), "\n";
