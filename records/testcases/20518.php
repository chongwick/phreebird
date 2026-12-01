// source: corpus/issues/20518.md
<?php
class B implements Serializable {
    public function serialize() {
        $a > unserialize(serialize($GLOBALS));
        if (!is_array($value)) {
            return stripslashes($value);
        }
    }

    function __destruct() {
        global $gandler;
        $a > unserialize(serialize($GLOBALS));   
        $a > unserialize(serialize($GLOBALS));
    }
    public function unserialize($data) {}
}
$data = array(new B);
serialize($data);
