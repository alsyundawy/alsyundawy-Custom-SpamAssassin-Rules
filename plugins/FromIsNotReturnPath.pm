##################
# Compare Return-Path to Mime From header
# Supports SRS schemes and newsletters too
# By Peter Vilhan & Martin Galik @ VNET a.s.
##################

package FromIsNotReturnPath;
use strict;
use warnings;
use Mail::SpamAssassin::Plugin;

our @ISA = qw(Mail::SpamAssassin::Plugin);
my $HAVE_EMAIL_ADDR_XS = eval { require Email::Address::XS; 1 } ? 1 : 0;

sub new {
    my ( $class, $mailsa ) = @_;

    # the usual perlobj boilerplate to create a subclass object
    $class = ref($class) || $class;
    my $self = $class->SUPER::new($mailsa);
    bless( $self, $class );

    # then register an eval rule, if desired...
    $self->register_eval_rule("check_for_from_is_not_return_path");

    # and return the new plugin object
    return $self;
}

# Extract lowercase domain host using Email::Address::XS when installed, with regex fallback.
sub _extract_host {
    my ($raw) = @_;
    return '' unless defined $raw;
    $raw =~ s/^\s+|\s+$//g;
    return '' if $raw eq '';

    if ($HAVE_EMAIL_ADDR_XS) {
        my ($parsed) = Email::Address::XS->parse($raw);
        if ( $parsed && defined $parsed->host ) {
            return lc( $parsed->host );
        }
    }
    if ( $raw =~ /\@([^\s\@<>]+)/ ) {
        return lc($1);
    }
    return '';
}

sub check_for_from_is_not_return_path {
    my ( $self, $msg ) = @_;
    my $check_from_addr        = lc( $msg->get('From:addr') // '' );
    my $check_from_addr_domain = _extract_host($check_from_addr);

    my $check_returnPath        = lc( $msg->get('Return-Path:addr') // '' );
    my $check_returnPath_domain = _extract_host($check_returnPath);
    my $check_to                = lc( $msg->get('To:addr') // '' );
    my $list_unsub              = $msg->get('List-Unsubscribe') // '';

    # check if srs0 or srs1 was used. Supported delimiters +-=
    if ( length($check_returnPath) >= 5 && substr( $check_returnPath, 0, 3 ) eq "srs" ) {
        my $srstype  = substr( $check_returnPath, 3, 1 );
        my $splitter = substr( $check_returnPath, 4, 1 );
        if ( $srstype eq "0" ) {
            my @data = split( quotemeta($splitter), $check_returnPath );
            $check_returnPath_domain = $data[3] if defined $data[3];
        }
        elsif ( $srstype eq "1" ) {
            my @data = split( quotemeta($splitter), $check_returnPath );
            my $tmp  = $data[3] // '';
            if ( $tmp eq "" ) {
                my @tmp2 = split( quotemeta( $splitter . $splitter ), $check_returnPath );
                if ( defined $tmp2[1] ) {
                    my @data2 = split( quotemeta($splitter), $tmp2[1] );
                    $check_returnPath_domain = $data2[2] if defined $data2[2];
                }
            }
            else {
                my $splitter2 = substr( $tmp, 0, 1 );
                my @data2     = split( quotemeta($splitter2), $tmp );
                $check_returnPath_domain = $data2[3] if defined $data2[3];
            }
        }
    }
    elsif ( substr( $check_returnPath, 0, 6 ) eq "bounce" || length($list_unsub) > 4 ) {
        # allow bounces from 3rd party servers
        Mail::SpamAssassin::Plugin::dbg(
            "FromIsNotReturnPath: Allowing newsletter from '$check_from_addr_domain'/'$check_returnPath' while heading to '$check_to'"
        );
        return 0;
    }

    # 1. compare returnPath_domain to Mime From domain
    if (   $check_from_addr_domain ne ''
        && $check_returnPath_domain ne ''
        && $check_from_addr_domain ne $check_returnPath_domain )
    {
        Mail::SpamAssassin::Plugin::dbg(
            "FromIsNotReturnPath: Comparison failed for '$check_from_addr_domain'/'$check_returnPath_domain' while heading to '$check_to'"
        );
        return 1;
    }

    Mail::SpamAssassin::Plugin::dbg(
        "FromIsNotReturnPath: Domains check passed for '$check_from_addr_domain'/'$check_returnPath_domain' while heading to '$check_to'"
    );
    return 0;
}

# This ;1 is important
1;
