# SpamAssassin plugin: optional whitelist exemption for From/Reply-To checks.
# Compatible with 01_extremeshok_fromreplyto.cf on SpamAssassin 4.0 / Perl 5.40+.
package FromIsNotReplyToWhitelist;

use strict;
use warnings;
use Mail::SpamAssassin::Plugin;

our @ISA = qw(Mail::SpamAssassin::Plugin);

# Add trusted exact addresses or domains in lowercase below if needed.
my %WHITELIST_ADDRESSES = ();
my %WHITELIST_DOMAINS   = ();

sub new {
    my ( $class, $mailsa ) = @_;
    $class = ref($class) || $class;
    my $self = $class->SUPER::new($mailsa);
    bless( $self, $class );
    $self->register_eval_rule('check_for_from_is_not_reply_to_whitelist');
    return $self;
}

# Return 1 only when From or Reply-To matches a configured whitelist entry.
sub check_for_from_is_not_reply_to_whitelist {
    my ( $self, $msg ) = @_;
    return 0 unless %WHITELIST_ADDRESSES || %WHITELIST_DOMAINS;

    for my $hdr ( 'From:addr', 'Reply-To:addr' ) {
        my $addr = lc( $msg->get($hdr) // '' );
        $addr =~ s/^\s+|\s+$//g;
        next if $addr eq '';
        return 1 if exists $WHITELIST_ADDRESSES{$addr};
        if ( $addr =~ /\@([^\s\@<>]+)$/ ) {
            return 1 if exists $WHITELIST_DOMAINS{$1};
        }
    }
    return 0;
}

1;
