package ReceivedCheckInternal;
1;

use strict;
use warnings;

use Mail::SpamAssassin;
use Mail::SpamAssassin::Plugin;
our @ISA = qw(Mail::SpamAssassin::Plugin);


sub new {
        my ($class, $mailsa) = @_;
        $class = ref($class) || $class;
        my $self = $class->SUPER::new( $mailsa );
        bless ($self, $class);
        $self->register_eval_rule ( 'check_for_received_check_internal' );

        return $self;
}


# Los pescadores más profesionales suelen dar nombres claramente relacionados con la institución sobre la cual están enviando correos
sub check_for_received_check_internal {
        my ($self, $msg) = @_;

        my $relay = $msg->get('Received') // '';

        my %confiables = map { $_ => 1 } ( '190.86.223.2', '10.10.20.2', '10.10.20.22' );

        Mail::SpamAssassin::Plugin::dbg("ReceivedCheckInternal: $relay");
        while ( $relay =~ /((?:[0-9]{1,3}\.){3}[0-9]{1,3})/g ) {
            my $ip = $1;
            if ( !exists $confiables{$ip} ) {
                Mail::SpamAssassin::Plugin::dbg("ReceivedCheckInternal: $ip no es una dirección confiable");
                return 1;
            }
            else {
                Mail::SpamAssassin::Plugin::dbg("ReceivedCheckInternal: Esta dirección es confiable $ip");
            }
        }

        return 0;
}

