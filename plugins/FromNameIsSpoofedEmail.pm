##################
# Detect the presence of an email in place of the name inside of Mime From header. Triggers only in case email is detected and differs from the value of name.
# Eg: "spoofed@email.example" <real@sender.example>
# By Peter Vilhan & Martin Galik @ VNET a.s.
##################

package FromNameIsSpoofedEmail;
use strict;
use warnings;
use Mail::SpamAssassin::Plugin;

our @ISA = qw(Mail::SpamAssassin::Plugin);
my $HAVE_EMAIL_VALID   = eval { require Email::Valid; 1 }       ? 1 : 0;
my $HAVE_EMAIL_ADDR_XS = eval { require Email::Address::XS; 1 } ? 1 : 0;

sub new {
    my ( $class, $mailsa ) = @_;

    # the usual perlobj boilerplate to create a subclass object
    $class = ref($class) || $class;
    my $self = $class->SUPER::new($mailsa);
    bless( $self, $class );

    # then register an eval rule, if desired...
    $self->register_eval_rule("check_for_from_name_is_not_spoofed_email");

    # and return the new plugin object
    return $self;
}

# Validate bare email address without requiring Email::Valid.
sub _is_valid_email {
    my ($raw) = @_;
    return 0 unless defined $raw;
    $raw =~ s/^\s+|\s+$//g;
    $raw =~ s/^"(.*)"$/$1/;
    return 0 if $raw eq '';

    if ($HAVE_EMAIL_VALID) {
        return Email::Valid->address($raw) ? 1 : 0;
    }
    if ($HAVE_EMAIL_ADDR_XS) {
        my $addr = Email::Address::XS->parse_bare_address($raw);
        return ( $addr
              && $addr->is_valid
              && defined $addr->user
              && defined $addr->host
              && $addr->host =~ /\./ ) ? 1 : 0;
    }
    return ( $raw =~ /\A[A-Za-z0-9.!#\$%&'*+\/=?^_`{|}~-]+\@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\z/ ) ? 1 : 0;
}

sub check_for_from_name_is_not_spoofed_email {
    my ( $self, $msg ) = @_;
    my $check_from_name = lc( $msg->get('From:name') // '' );
    $check_from_name =~ s/^\s+|\s+$//g;
    $check_from_name =~ s/^"(.*)"$/$1/;

    my $check_from_name_is_email = _is_valid_email($check_from_name);

    if ($check_from_name_is_email) {
        my $check_from_addr = lc( $msg->get('From:addr') // '' );
        $check_from_addr =~ s/^\s+|\s+$//g;
        my $check_from_addr_is_email = _is_valid_email($check_from_addr);

        if ( $check_from_addr_is_email && $check_from_name ne $check_from_addr ) {
            Mail::SpamAssassin::Plugin::dbg(
                "FromNameIsSpoofedEmail: Email addresses differs '$check_from_name'/'$check_from_addr'!"
            );
            return 1;
        }
        Mail::SpamAssassin::Plugin::dbg(
            "FromNameIsSpoofedEmail: Email addresses passed the check '$check_from_name'/'$check_from_addr'!"
        );
    }

    return 0;
}

# This ;1 is important
1;
