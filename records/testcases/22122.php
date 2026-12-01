// source: corpus/issues/22122.md
<?php

class Auth {
    public string $state = "alive";

    public function authorize(int $action, ...$args): int {
        global $db;
        $db->setAuthorizer(null);
        echo $this->state;
        return SQLite3::OK;
    }
}

$db = new SQLite3(':memory:');
$auth = new Auth();
$db->setAuthorizer([$auth, 'authorize']);
unset($auth);

$db->exec('SELECT 1');
