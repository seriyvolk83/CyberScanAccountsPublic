# CyberScanAccountsPublic

## How to use

To list the accounts presented in the system the administrator can run the following command on dev-ws2:
```
$ cd /home/user/CyberScanAccounts
$ python3 run.py --local
```
 
To store the current state of the accounts on the machines the following command need to be executed (it will scan and store the found accounts in a local .cvs file in `./report/commits/` for further usage:
```
$ python3 run.py --local --commit
```
Administrator manually runs the utility in difference mode when he needs to check the accounts for difference.
```
$ python3 run.py --local --diff
``` 

The utility also has a few other options: to limit the number of scanned machines use `-t <name or IP address>`, e.g.
```
$ python3 run.py --local -t GitLab
```
