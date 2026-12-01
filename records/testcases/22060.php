// source: corpus/issues/22060.md
<?php

class Loader {
    public string $data = "sensitive";

    public function load(string $class): void {
        spl_autoload_unregister([$this, 'load']);

        echo $this->data;
    }
}

$obj = new Loader();
spl_autoload_register([$obj, 'load']);
unset($obj);

new NonExistentClass42();
