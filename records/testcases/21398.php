// source: corpus/issues/21398.md
<?php
set_error_handler(function($code, $msg) {
    echo "Err: $msg\n";
    $GLOBALS['a']='';
});
$ftp = ftp_connect('127.0.0.1', $port);
$oid1 = 'SNMPv2-MIB::sysContact.0';
$oldvalue1 = snmpget($hostname, $communityWrite, $oid1, $timeout, $retries);
var_dump((snmpget($hostname, $communityWrite, $oid1, $timeout, $retries) === $oldvalue1));
$end   = new DateTime('2010-03-14 03:30:00');
for ($i_0 = 0; $i_0 < 10; $i_0++) {
    $a = new stdClass();
    $a->$x = "string('')";
    var_dump($a);
}
