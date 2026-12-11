from wazuh.alert_parser import parse_wazuh_alert



wazuh_event = {


"rule":
{
"id":"5710",
"description":"sshd failed login attempt"
},


"agent":
{
"name":"ubuntu-server"
},


"data":
{
"srcip":"20.89.48.223",
"user":"admin"
}

}



alert = parse_wazuh_alert(
    wazuh_event
)


print(
"===== PARSED WAZUH ALERT ====="
)

print(alert)
