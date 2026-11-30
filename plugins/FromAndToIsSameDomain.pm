# SpamAssassin plugin: detect when From domain matches To domain.
# Compatible with 01_extremeshok_fromreplyto.cf on SpamAssassin 4.0 / Perl 5.40+.
package FromAndToIsSameDomain;

use strict;
use warnings;
use Mail::SpamAssassin::Plugin;

our @ISA = qw(Mail::SpamAssassin::Plugin);

sub new {
    my ( $class, $mailsa ) = @_;
    $class = ref($class) || $class;
    my $self = $class->SUPER::new($mailsa);
    bless( $self, $class );
    $self->register_eval_rule('check_for_from_and_to_is_same_domain');
    return $self;
}

sub _domain_of {
    my ($addr) = @_;
    return '' unless defined $addr;
    $addr = lc($addr);
    $addr =~ s/^\s+|\s+$//g;
    return $addr =~ /\@([^\s\@<>]+)$/ ? $1 : '';
}

# Return 1 when From and To exist and share the exact same domain.
sub check_for_from_and_to_is_same_domain {
    my ( $self, $msg ) = @_;
    my $from_dom = _domain_of( $msg->get('From:addr') );
    my $to_dom   = _domain_of( $msg->get('To:addr') );

    return 0 if $from_dom eq '' || $to_dom eq '';
    return $from_dom eq $to_dom ? 1 : 0;
}

1;
