#!/bin/sh
timestamp="`/home/dev/feedback/uid66782/regress/timestamp`"
logfile="/home/dev/feedback/uid66782/regress/log/${timestamp}.ssh.$$.log"
echo "Executing: /home/dev/feedback/uid66782/ssh $@" log ${logfile} >>/home/dev/feedback/uid66782/regress/regress.log
echo "Executing: /home/dev/feedback/uid66782/ssh $@" >>${logfile}
for i in "$@";do shift;case "$i" in -q):;; *) set -- "$@" "$i";;esac;done
rm -f /home/dev/feedback/uid66782/regress/ssh.log
ln -f -s ${logfile} /home/dev/feedback/uid66782/regress/ssh.log
exec /home/dev/feedback/uid66782/ssh -E${logfile} "$@"
