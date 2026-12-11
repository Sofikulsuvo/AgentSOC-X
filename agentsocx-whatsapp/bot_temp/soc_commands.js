// =====================================================
// AgentSOC-X WhatsApp Response Action Executor
// =====================================================


const axios = require("axios");


const API =
"http://127.0.0.1:5000";






// =====================================================
// Execute SOC Action
// =====================================================


async function executeSOCCommand(
    intent,
    text,
    sender
){


    console.log(

        "[SOC ACTION]",

        intent,

        text

    );



    try{


        switch(intent){



            // =====================================
            // BLOCK IP
            // =====================================


            case "block_ip":
            {


                const ip =
                extractIP(text);



                if(!ip)

                    return "❌ IP address required";




                const response =

                await axios.post(


                    `${API}/api/responses/block`,


                    {

                        ip: ip,

                        requester: sender

                    }


                );



                return formatResponse(

                    response.data

                );


            }









            // =====================================
            // UNBLOCK IP
            // =====================================


            case "unblock_ip":
            {


                const ip =
                extractIP(text);



                if(!ip)

                    return "❌ IP address required";




                const response =

                await axios.post(


                    `${API}/api/responses/unblock`,


                    {

                        ip: ip,

                        requester: sender

                    }


                );



                return formatResponse(

                    response.data

                );


            }









            // =====================================
            // DISABLE USER
            // =====================================


            case "disable_user":
            {


                const username =
                extractUsername(text);



                if(!username)

                    return "❌ Username required";




                const response =

                await axios.post(


                    `${API}/api/user/disable`,


                    {

                        username: username,

                        requester: sender

                    }


                );



                return formatResponse(

                    response.data

                );


            }









            // =====================================
            // ENABLE USER
            // =====================================


            case "enable_user":
            {


                const username =
                extractUsername(text);



                if(!username)

                    return "❌ Username required";




                const response =

                await axios.post(


                    `${API}/api/user/enable`,


                    {

                        username: username,

                        requester: sender

                    }


                );



                return formatResponse(

                    response.data

                );


            }









            // =====================================
            // ROLLBACK
            // =====================================


            case "rollback":
            {


                const incident =

                extractIncidentID(text);



                if(!incident)

                    return "❌ Incident ID required";




                const response =

                await axios.post(


                    `${API}/api/responses/rollback`,


                    {

                        incident_id: incident,

                        requester: sender

                    }


                );



                return formatResponse(

                    response.data

                );


            }









            default:


                return (

                    "❌ Unknown SOC action: "

                    + intent

                );


        }



    }


    catch(error){


        console.log(

            "[SOC ACTION ERROR]",

            error.message

        );



        return (

`⚠️ AgentSOC-X Action Failed

${error.message}`

        );


    }


}









// =====================================================
// Extract IP
// =====================================================


function extractIP(text){


    const result =

    text.match(

        /\b\d{1,3}(?:\.\d{1,3}){3}\b/

    );


    return result ?

    result[0]

    :

    null;


}









// =====================================================
// Extract Username
// =====================================================


function extractUsername(text){


    const words =

    text

    .trim()

    .split(/\s+/);



    const ignore = [

        "disable",

        "enable",

        "user",

        "account",

        "please",

        "the"

    ];



    return words

    .filter(

        word =>

        !ignore.includes(

            word.toLowerCase()

        )

    )

    .pop() || null;


}









// =====================================================
// Extract Incident ID
// =====================================================


function extractIncidentID(text){


    const result =

    text.match(

        /INC-\d{8}-\d+/i

    );


    return result ?

    result[0].toUpperCase()

    :

    null;


}









// =====================================================
// Format Response
// =====================================================


function formatResponse(data){


    if(!data)

        return "No response";



    if(typeof data === "string")

        return data;



    if(data.message)

        return data.message;



    return JSON.stringify(

        data,

        null,

        2

    );


}









module.exports = {


    executeSOCCommand

};
