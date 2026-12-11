from whatsapp.notifier import format_message


incident = {

"incident_id":"INC-001",

"event":"Failed login attempts",

"source_ip":"20.89.48.223",

"username":"admin",

"risk_score":90,

"mitre":[
{
"technique_id":"T1110",
"name":"Brute Force"
}
],

"decision":
{
"action":"block_ip",
"priority":"critical"
}

}


print(
format_message(incident)
)
