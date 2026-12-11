// =====================================================
// AgentSOC-X LLM API Client
// =====================================================


const axios = require("axios");



const API =
"http://127.0.0.1:5000";






// =====================================================
// Ask AgentSOC-X
// =====================================================


async function askAgentSOC(message){


    try{


        console.log(

            "[LLM API] Sending:",

            message

        );




        const response = await axios.post(


            `${API}/api/soc/chat`,


            {

                message: message

            },

            {

                timeout:120000

            }


        );





        return formatResponse(

            response.data

        );




    }


    catch(error){



        console.log(

            "[LLM API ERROR]",

            error.message

        );



        if(error.response){


            return (

`⚠️ AgentSOC-X API Error

Status: ${error.response.status}

${JSON.stringify(

error.response.data,

null,

2

)}`

            );


        }




        return (

`⚠️ AgentSOC-X Connection Failed

${error.message}`

        );



    }


}









// =====================================================
// Response Formatter
// =====================================================


function formatResponse(data){



    if(!data)

        return "No response";






    // FastAPI:

    // {
    //  status:"success",
    //  source:"SOC+OLLAMA",
    //  answer:"..."
    // }



    if(data.answer){



        if(

            typeof data.answer === "string"

        )

            return data.answer;






        return JSON.stringify(

            data.answer,

            null,

            2

        );


    }








    if(typeof data === "string")

        return data;







    return JSON.stringify(

        data,

        null,

        2

    );



}









module.exports = {


    askAgentSOC


};
