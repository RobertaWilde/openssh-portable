#	Placed in the Public Domain.

tid="certificate CA constraints"

rm -f $OBJ/authorized_keys_${USER}* $OBJ/cert_constraint_*
rm -f $OBJ/cert_constraint_principals*

grep -v -E 'AuthorizedKeysFile|TrustedUserCAKeys|AuthorizedPrincipals' \
    $OBJ/sshd_proxy > $OBJ/sshd_proxy_bak
cat >> $OBJ/sshd_proxy_bak <<EOD
AuthorizedKeysFile $OBJ/authorized_keys_%u_*
PubkeyAcceptedAlgorithms ssh-ed25519*
EOD
cp $OBJ/ssh_proxy $OBJ/ssh_proxy_bak

touch $OBJ/authorized_keys_${USER}_A
touch $OBJ/authorized_keys_${USER}_Z

${SSHKEYGEN} -q -N '' -t ed25519 -f $OBJ/cert_constraint_ca || \
	fatal "could not generate CA key"
${SSHKEYGEN} -q -N '' -t ed25519 -f $OBJ/cert_constraint_key || \
	fatal "could not generate user key"

# A certificate that satisfies every CA constraint.
${SSHKEYGEN} -q -s $OBJ/cert_constraint_ca -I "valid constraint cert" \
    -n "${USER}" -V-1h:+2h $OBJ/cert_constraint_key.pub || \
	fatal "could not sign valid certificate"
mv $OBJ/cert_constraint_key-cert.pub \
    $OBJ/cert_constraint_valid-cert.pub

# Unauthorised subject: the sole principal is not the requested user.
${SSHKEYGEN} -q -s $OBJ/cert_constraint_ca -I "wrong subject cert" \
    -n "not-${USER}" -V-1h:+2h $OBJ/cert_constraint_key.pub || \
	fatal "could not sign wrong-subject certificate"
mv $OBJ/cert_constraint_key-cert.pub \
    $OBJ/cert_constraint_subject-cert.pub

# Unauthorised purpose: a host certificate cannot authenticate a user.
${SSHKEYGEN} -q -s $OBJ/cert_constraint_ca -I "wrong purpose cert" \
    -h -n "${USER}" -V-1h:+2h $OBJ/cert_constraint_key.pub || \
	fatal "could not sign host certificate"
mv $OBJ/cert_constraint_key-cert.pub \
    $OBJ/cert_constraint_purpose-cert.pub

# Unauthorised validity: the certificate expired in 1990.
${SSHKEYGEN} -q -s $OBJ/cert_constraint_ca -I "expired cert" \
    -n "${USER}" -V19800101:19900101 $OBJ/cert_constraint_key.pub || \
	fatal "could not sign expired certificate"
mv $OBJ/cert_constraint_key-cert.pub \
    $OBJ/cert_constraint_expired-cert.pub

# Unrecognised critical option: must not be silently ignored.
${SSHKEYGEN} -q -s $OBJ/cert_constraint_ca -I "critical option cert" \
    -n "${USER}" -V-1h:+2h \
    -O critical:unrecognized=value $OBJ/cert_constraint_key.pub || \
	fatal "could not sign certificate with critical option"
mv $OBJ/cert_constraint_key-cert.pub \
    $OBJ/cert_constraint_critical-cert.pub

configure_mode()
{
	mode=$1
	rm -f $OBJ/authorized_keys_${USER}_X
	case "$mode" in
	trusted)
		(
			cat $OBJ/sshd_proxy_bak
			echo "TrustedUserCAKeys $OBJ/cert_constraint_ca.pub"
		) > $OBJ/sshd_proxy
		;;
	authorized_keys)
		(
			printf 'cert-authority '
			cat $OBJ/cert_constraint_ca.pub
		) > $OBJ/authorized_keys_${USER}_X
		cat $OBJ/sshd_proxy_bak > $OBJ/sshd_proxy
		;;
	*)
		fatal "unknown authentication mode $mode"
		;;
	esac
	${SSHD} -t -f $OBJ/sshd_proxy || fatal "sshd_proxy broken"
}

check_cert()
{
	mode=$1
	result=$2
	cert=$3
	pattern=$4

	verbose "$tid: $mode expect $result"
	cp $OBJ/$cert $OBJ/cert_constraint_key-cert.pub || \
		fail "missing test certificate $cert"
	${SSH} -i $OBJ/cert_constraint_key -F $OBJ/ssh_proxy \
	    somehost true >/dev/null 2>&1
	rc=$?
	if [ "$result" = success ]; then
		if [ $rc -ne 0 ]; then
			fail "$mode certificate login failed"
		fi
	else
		if [ $rc -eq 0 ]; then
			fail "$mode certificate login succeeded unexpectedly"
		fi
		if ! grep -F "$pattern" $TEST_SSHD_LOGFILE >/dev/null 2>&1 &&
		    ! grep -F "$pattern" $TEST_SSH_LOGFILE >/dev/null 2>&1; then
			verbose "missing rejection reason: $pattern"
			fail "$mode certificate rejection lacked reason: $pattern"
		fi
	fi
}

for mode in trusted authorized_keys; do
	configure_mode "$mode"
	check_cert "$mode" success \
	    cert_constraint_valid-cert.pub "Accepted certificate ID"
	check_cert "$mode" failure \
	    cert_constraint_subject-cert.pub "Certificate subject constraint failed"
	check_cert "$mode" failure \
	    cert_constraint_purpose-cert.pub "not a user certificate"
	check_cert "$mode" failure \
	    cert_constraint_expired-cert.pub "Certificate validity constraint failed"
	check_cert "$mode" failure \
	    cert_constraint_critical-cert.pub "Unsupported critical certificate option"
done

rm -f $OBJ/authorized_keys_${USER}* $OBJ/cert_constraint_*
rm -f $OBJ/cert_constraint_principals*
