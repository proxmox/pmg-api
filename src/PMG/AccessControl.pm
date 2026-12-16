package PMG::AccessControl;

use strict;
use warnings;
use Authen::PAM qw(:constants);

use PVE::Tools;
use PVE::INotify;
use PVE::JSONSchema qw(get_standard_option);
use PVE::Exception qw(raise raise_perm_exc);

use PMG::UserConfig;
use PMG::LDAPConfig;
use PMG::LDAPSet;
use PMG::TFAConfig;

use PMG::Auth::Plugin;
use PMG::Auth::OIDC;
use PMG::Auth::PAM;
use PMG::Auth::PMG;

PMG::Auth::OIDC->register();
PMG::Auth::PAM->register();
PMG::Auth::PMG->register();
PMG::Auth::Plugin->init();

sub normalize_path {
    my $path = shift;

    $path =~ s|/+|/|g;
    $path =~ s|/\z||;
    $path = '/' if !$path;
    $path = "/$path" if $path !~ m|^/|;
    return undef if $path !~ m|^[[:alnum:]\.\-\_\/]+\z|;

    return $path;
}

# returns $tfa_challenge, undef if no further authentication needed
sub authenticate_2nd : prototype($$$) {
    my ($username, $tfa_response, $tfa_challenge) = @_;

    my $tfa = PMG::TFAConfig->new();

    my $origin;
    if (!$tfa->has_webauthn_origin()) {
        my $rpcenv = PMG::RESTEnvironment->get();
        $origin = 'https://' . $rpcenv->get_request_host(1);
    }

    my $lock_conf_and_verify = sub {
        my ($username, $tfa_challenge, $tfa_response) = @_;

        my $result;
        PMG::TFAConfig::lock_config(sub {
            my $tfa = PMG::TFAConfig->new();

            $result = $tfa->authentication_verify2(
                $username, $tfa_challenge, $tfa_response, $origin,
            );
            if (!$result) {
                # Sanity check, should be unreachable.
                die "2nd factor failed\n";
            }

            if ($result->{'needs-saving'}) {
                $tfa->write();
            }

            if ($result->{'totp-limit-reached'}) {
                # FIXME: Notify/Send-mail to the user (or admin/root if none configured)
                die "failed 2nd factor: TOTP limit reached, locked\n";
            }
            if ($result->{'tfa-limit-reached'}) {
                # FIXME: Notify/Send-mail to the user (or admin/root if none configured)
                die "failed 2nd factor: TFA limit reached, user locked out\n";
            }
            if (!$result->{'result'}) {
                # "Regular" failure.
                die "failed 2nd factor\n";
            }
        });
    };

    if (defined($tfa_challenge)) {
        (undef, undef, $tfa_challenge) = PMG::Ticket::verify_ticket($tfa_challenge, $username, 0);
        $lock_conf_and_verify->($username, $tfa_challenge, $tfa_response);
        $tfa_challenge = undef;
    } else {
        $tfa_challenge = $tfa->authentication_challenge($username, $origin);
        if (defined($tfa_response)) {
            if (defined($tfa_challenge)) {
                $lock_conf_and_verify->($username, $tfa_challenge, $tfa_response);
            } else {
                die "no such challenge\n";
            }
        }
    }

    return $tfa_challenge;
}

# authenticate the first factor (password of the user)
sub authenticate_user_first_factor : prototype($$) {
    my ($username, $password) = @_;

    die "no username specified\n" if !$username;

    my ($ruid, $realm);

    ($username, $ruid, $realm) = PMG::Utils::verify_username($username);

    if ($realm eq 'pam') {
        die "invalid pam user (only root allowed)\n" if $ruid ne 'root';
        authenticate_pam_user($ruid, $password);
    } elsif ($realm eq 'pmg') {
        my $usercfg = PMG::UserConfig->new();
        $usercfg->authenticate_user($username, $password);
    } elsif ($realm eq 'quarantine') {
        my $ldap_cfg = PMG::LDAPConfig->new();
        my $ldap = PMG::LDAPSet->new_from_ldap_cfg($ldap_cfg, 1);

        if (my $ldapinfo = $ldap->account_info($ruid, $password)) {
            my $pmail = $ldapinfo->{pmail};
            return $pmail . '@quarantine';
        }
        die "ldap login failed\n";
    } else {
        if (PMG::Auth::Plugin::is_valid_realm($realm)) {
            my $realm_cfg = PVE::INotify::read_file(PMG::Auth::Plugin->realm_conf_id());
            my $cfg = $realm_cfg->{ids}->{$realm};
            my $plugin = PMG::Auth::Plugin->lookup($cfg->{type});
            $plugin->authenticate_user($cfg, $realm, $ruid, $password);
        } else {
            die "no such realm '$realm'\n";
        }
    }

    return $username;
}

# password should be utf8 encoded
# Note: some plugins delay/sleep if auth fails
#
# returns ($username, $tfa_challenge)
sub authenticate_user : prototype($$$$) {
    my ($username, $password, $otp, $tfa_challenge) = @_;

    die "no username specified\n" if !$username;

    my ($ruid, $realm);

    ($username, $ruid, $realm) = PMG::Utils::verify_username($username);

    if (defined($tfa_challenge)) {
        # This is the 2nd factor, use the password for the OTP response.
        my $tfa_challenge = authenticate_2nd($username, $password, $tfa_challenge);
        return wantarray ? ($username, $tfa_challenge) : $username;
    }

    $username = authenticate_user_first_factor($username, $password);
    return wantarray ? ($username, undef) : $username if $realm eq 'quarantine';

    # This is the first factor with an optional immediate 2nd factor for TOTP:
    $tfa_challenge = authenticate_2nd($username, $otp, undef);

    return wantarray ? ($username, $tfa_challenge) : $username;
}

sub set_user_password {
    my ($username, $password) = @_;

    my ($ruid, $realm);

    ($username, $ruid, $realm) = PMG::Utils::verify_username($username);

    if ($realm eq 'pam') {
        die "invalid pam user (only root allowed)\n" if $ruid ne 'root';

        my $cmd = ['usermod'];

        my $epw = PVE::Tools::encrypt_pw($password);

        push @$cmd, '-p', $epw, $ruid;

        PVE::Tools::run_command($cmd, errmsg => "change password for '$ruid' failed");

    } elsif ($realm eq 'pmg') {
        PMG::UserConfig->set_user_password($username, $password);
    } else {
        if (PMG::Auth::Plugin::is_valid_realm($realm)) {
            my $realm_cfg = PVE::INotify::read_file(PMG::Auth::Plugin->realm_conf_id());
            my $cfg = $realm_cfg->{ids}->{$realm};
            my $plugin = PMG::Auth::Plugin->lookup($cfg->{type});
            $plugin->store_password($cfg, $realm, $username, $password);
        } else {
            die "no such realm '$realm'\n";
        }
    }
}

# test if user exists and is enabled
# returns: role
sub check_user_enabled {
    my ($usercfg, $username_raw, $noerr) = @_;

    my ($username, $ruid, $realm) = PMG::Utils::verify_username($username_raw, 1);

    if ($realm && $ruid) {
        if ($realm eq 'pam') {
            return 'root' if $ruid eq 'root';
        } elsif ($realm eq 'pmg') {
            my $usercfg = PMG::UserConfig->new();
            my $data = $usercfg->lookup_user_data($username, $noerr);
            return $data->{role} if $data && $data->{enable};
        } elsif ($realm eq 'quarantine') {
            return 'quser';
        } else {
            if (PMG::Auth::Plugin::is_valid_realm($realm)) {
                my $usercfg = PMG::UserConfig->new();
                my $data = $usercfg->lookup_user_data($username, $noerr);
                return $data->{role} if $data && $data->{enable};
            }
        }
    }

    raise_perm_exc("user '$username_raw' is disabled") if !$noerr;

    return undef;
}

sub check_user_exist {
    my ($usercfg, $username, $noerr) = @_;

    $username = PMG::Utils::verify_username($username, $noerr);
    return undef if !$username;
    return $usercfg->{$username} if $usercfg && $usercfg->{$username};

    die "no such user ('$username')\n" if !$noerr;

    return undef;
}

sub authenticate_pam_user {
    my ($username, $password) = @_;

    # user need to be able to read /etc/passwd /etc/shadow

    my $pamh = Authen::PAM->new(
        'proxmox-mailgateway-auth',
        $username,
        sub {
            my @res;
            while (@_) {
                my $msg_type = shift;
                my $msg = shift;
                push @res, (0, $password);
            }
            push @res, 0;
            return @res;
        },
    );

    if (my $rpcenv = PMG::RESTEnvironment->get()) {
        if (my $ip = $rpcenv->get_client_ip()) {
            $pamh->pam_set_item(PAM_RHOST(), $ip);
        }
    }

    if (!ref($pamh)) {
        my $err = $pamh->pam_strerror($pamh);
        die "Error during PAM init: $err";
    }

    my $res;

    if (($res = $pamh->pam_authenticate(PAM_DISALLOW_NULL_AUTHTOK)) != PAM_SUCCESS) {
        my $err = $pamh->pam_strerror($res);
        die "auth failed: $err\n";
    }

    if (($res = $pamh->pam_acct_mgmt(PAM_DISALLOW_NULL_AUTHTOK)) != PAM_SUCCESS) {
        my $err = $pamh->pam_strerror($res);
        die "auth failed: $err\n";
    }

    $pamh = 0; # call destructor

    return 1;
}

1;
