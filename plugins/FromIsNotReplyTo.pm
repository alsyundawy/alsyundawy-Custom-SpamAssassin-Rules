# SpamAssassin plugin: detect when From address differs from Reply-To address.
# Compatible with 01_extremeshok_fromreplyto.cf on SpamAssassin 4.0 / Perl 5.40+.
package FromIsNotReplyTo;

use strict;
use warnings;
use Mail::SpamAssassin::Plugin;

our @ISA = qw(Mail::SpamAssassin::Plugin);

sub new {
    my ( $class, $mailsa ) = @_;
    $class = ref($class) || $class;
    my $self = $class->SUPER::new($mailsa);
    bless( $self, $class );
    $self->register_eval_rule('check_for_from_is_not_reply_to');
    return $self;
}

# Return 1 when both From and Reply-To contain distinct email addresses.
sub check_for_from_is_not_reply_to {
    my ( $self, $msg ) = @_;
    my $from     = lc( $msg->get('From:addr') // '' );
    my $reply_to = lc( $msg->get('Reply-To:addr') // '' );
    $from     =~ s/^\s+|\s+$//g;
    $reply_to =~ s/^\s+|\s+$//g;

    return 0 if $from eq '' || $reply_to eq '';
    return $from ne $reply_to ? 1 : 0;
}

1;
