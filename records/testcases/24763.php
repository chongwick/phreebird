// source: corpus/issues/24763.md
<?php

set_time_limit(1);

class Victim
{
    public string $marker = 'ALIVE';
}

class Slow
{
    public function __destruct()
    {
        while (true) {
        }
    }
}

$victim = new Victim();
$slow = new Slow();

$loader = function () use ($victim, $slow) {
    echo $victim->marker, "\n";
};

unset($victim, $slow);

register_shutdown_function(function () {
    $cb = libxml_get_external_entity_loader();

    var_dump(get_debug_type($cb));

    if ($cb) {
        $cb();
    }
});

libxml_set_external_entity_loader($loader);
unset($loader);

libxml_set_external_entity_loader(null);
