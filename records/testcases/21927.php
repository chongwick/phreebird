// source: corpus/issues/21927.md
<?php

class FreeSelfOnRewind implements Iterator {
    public function __construct(private MultipleIterator $parent) {}

    public function rewind(): void {
        $this->parent->detachIterator($this);
        var_dump($this);
    }

    public function current(): mixed { return 0; }
    public function key(): mixed { return 0; }
    public function next(): void {}
    public function valid(): bool { return false; }
}

$mi = new MultipleIterator();
$mi->attachIterator(new FreeSelfOnRewind($mi));
$mi->rewind();
