// source: corpus/issues/25413.md
class H { function __toString() { global $n; $n = $n; return "abc"; } }
$n = "a";
var_dump(str_starts_with(new H, $n));
