// source: corpus/issues/22061.md
<?php
session_start();

class SelfRemover {
    public function __destruct() {
        unset($_SESSION['x']);
    }
}

$_SESSION['x'] = new SelfRemover();
session_unset();

echo "done\n";
