// source: corpus/issues/22759.md
<?php

[$reader, $writer] = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, 0);

$context = new Io\Poll\Context(Io\Poll\Backend::Epoll);
$handle = new StreamPollHandle($reader);

$first = $context->add($handle, [Io\Poll\Event::Read]);
$first->remove();

// Backend registration succeeds, but the Context hash insertion collides
// with $first and its failure is ignored.
$second = $context->add($handle, [Io\Poll\Event::Read]);

// Only $first is invalidated before php_poll_ctx is freed.
unset($context);

// $second still has active=true and the freed php_poll_ctx pointer.
$second->remove();
