#!/usr/bin/perl
# Relays RADIUS between eapol_test (127.0.0.1:<port>) and a server and forges an
# EAP-Nak: before each EAP-TLS Response of the peer but the first (the ClientHello,
# which a Nak may still replace), the server gets an Access-Request of the same NAS
# with the same State and EAP Identifier and a Nak instead of the Response. This is
# what somebody on the access link can cause (RFC 3748 7.1). Run by
# retransmit-tests.sh (scenario 15), which checks the files written here, in hex:
#   forged.<n>.auth, .state, .outstanding (the EAP-Request the server waits on), .reply
# Uses only perl-base; openssl computes the HMAC-MD5 of RFC 3579 3.2, with the
# throw-away interop secret on its command line.
use strict;
use warnings;
use Socket;

my ($port, $server, $secret, $dir) = @ARGV;
$SIG{TERM} = sub { exit 0 };

socket(my $nas, PF_INET, SOCK_DGRAM, 0) or die "socket: $!";
bind($nas, pack_sockaddr_in($port, inet_aton('127.0.0.1'))) or die "bind: $!";
socket(my $up, PF_INET, SOCK_DGRAM, 0) or die "socket: $!";
connect($up, pack_sockaddr_in(1812, inet_aton($server))) or die "connect: $!";

sub save { # save <name> <octets>: as hex
    my ($name, $octets) = @_;
    open(my $f, '>', "$dir/$name") or die "$name: $!";
    print $f unpack('H*', $octets);
    close $f;
}
sub attributes { # [type, value] of each attribute
    my ($packet, $at, @found) = (shift, 20);
    while ($at + 2 <= length $packet) {
        my ($type, $len) = unpack('CC', substr($packet, $at, 2));
        last if $len < 2;
        push @found, [$type, substr($packet, $at + 2, $len - 2)];
        $at += $len;
    }
    return @found;
}
sub value { # the joined values of the attributes of one type
    my ($type, @attrs) = @_;
    return join '', map { $_->[1] } grep { $_->[0] == $type } @attrs;
}
sub hmac_md5 {
    my $octets = shift;
    open(my $f, '>:raw', "$dir/forged.packet") or die $!;
    print $f $octets;
    close $f;
    open(my $p, '-|', 'openssl', 'dgst', '-md5', '-mac', 'HMAC', '-macopt', "key:$secret", '-binary',
        "$dir/forged.packet") or die $!;
    binmode $p;
    read($p, my $mac, 16) == 16 or die 'openssl gave no HMAC';
    close $p;
    return $mac;
}
sub ask { # the server's answer, or an empty string after 5 s
    send($up, shift, 0) or die "send: $!";
    my $ready = '';
    vec($ready, fileno($up), 1) = 1;
    return '' unless select($ready, undef, undef, 5);
    recv($up, my $reply, 4096, 0);
    return $reply // '';
}

my ($responses, $forged, $outstanding) = (0, 0, '');
save('relay.ready', '');
while (defined(my $peer = recv($nas, my $request, 4096, 0))) {
    my ($code, $identifier) = unpack('CC', $request);
    my @attrs = attributes($request);
    my $eap = value(79, @attrs);
    # EAP-Response (2) of Type EAP-TLS (13)
    if ($code == 1 && length $eap > 5 && ord($eap) == 2 && ord(substr($eap, 4, 1)) == 13 && ++$responses > 1) {
        $forged++;
        my $nak = pack('CCnCC', 2, ord(substr($eap, 1, 1)), 6, 3, 55); # wants EAP-TEAP
        my $body = join '', map { pack('CCa*', $_->[0], 2 + length $_->[1], $_->[1]) }
            (grep { $_->[0] != 79 && $_->[0] != 80 } @attrs), [79, $nak], [80, "\0" x 16];
        open(my $random, '<:raw', '/dev/urandom') or die $!;
        read($random, my $auth, 16) == 16 or die 'no random octets';
        my $packet = pack('CCn', 1, ($identifier + 128) % 256, 20 + length $body) . $auth . $body;
        substr($packet, -16) = hmac_md5($packet);
        save("forged.$forged.auth", $auth);
        save("forged.$forged.state", value(24, @attrs));
        save("forged.$forged.outstanding", $outstanding);
        save("forged.$forged.reply", ask($packet));
    }
    my $reply = ask($request);
    next if $reply eq '';
    $outstanding = value(79, attributes($reply));
    send($nas, $reply, 0, $peer);
}
