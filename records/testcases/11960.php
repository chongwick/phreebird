// source: corpus/issues/11960.md (2 blocks)

// --- block 0: block_0.php ---
--TEST--
Disable class with typed properties
--INI--
disable_classes=Exception
--XFAIL--
Use After Free due to types being freed by zend_disable_class()
--FILE--
<?php
$o = new Exception();
?>

// --- block 1: block_1.php ---
--TEST--
Disable class
--EXTENSIONS--
zend_test
reflection
--INI--
disable_classes=ReflectionMethod
--XFAIL--
Use After Free due to types being freed by zend_disable_class()
--FILE--
<?php

$o = new ReflectionMethod(Exception::class, "__toString");
?>
