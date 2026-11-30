# SpamAssassin plugin: detect when From domain differs from Reply-To domain.
# Compatible with 01_extremeshok_fromreplyto.cf on SpamAssassin 4.0 / Perl 5.40+.
package FromAndReplyToIsNotSameDomain;

use strict;
use warnings;
use Mail::SpamAssassin::Plugin;

our @ISA = qw(Mail::SpamAssassin::Plugin);

sub new {
    my ( $class, $mailsa ) = @_;
    $class = ref($class) || $class;
    my $self = $class->SUPER::new($mailsa);
    bless( $self, $class );
    $self->register_eval_rule('check_for_from_and_reply_to_is_not_same_domain');
    return $self;
}

sub _domain_of {
    my ($addr) = @_;
    return '' unless defined $addr;
    $addr = lc($addr);
    $addr =~ s/^\s+|\s+$//g;
    return $addr =~ /\@([^\s\@<>]+)$/ ? $1 : '';
}

# Return 1 when From and Reply-To exist and belong to unrelated domains.
sub check_for_from_and_reply_to_is_not_same_domain {
    my ( $self, $msg ) = @_;
    my $from_dom  = _domain_of( $msg->get('From:addr') );
    my $reply_dom = _domain_of( $msg->get('Reply-To:addr') );

    return 0 if $from_dom eq '' || $reply_dom eq '';
    return 0 if $from_dom eq $reply_dom;
    return 0 if $from_dom =~ /\.\Q$reply_dom\E$/ || $reply_dom =~ /\.\Q$from_dom\E$/;
    return 1;
}

1;
