#!/bin/sh
timestamp="`/home/dev/feedback/uid66782/regress/timestamp`"
logfile="/home/dev/feedback/uid66782/regress/log/${timestamp}.sshd.$$.log"
rm -f /home/dev/feedback/uid66782/regress/sshd.log
touch $logfile
test -z "" || chown dev $logfile
ln -f -s ${logfile} /home/dev/feedback/uid66782/regress/sshd.log
echo "Executing: /home/dev/feedback/uid66782/sshd $@" log ${logfile} >>/home/dev/feedback/uid66782/regress/regress.log
echo "Executing: /home/dev/feedback/uid66782/sshd $@" >>${logfile}
exec /home/dev/feedback/uid66782/sshd -E${logfile} "$@"
