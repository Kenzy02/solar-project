console.log('We are inside client.js');

/* on page load  */
window.onload = function() {
    const planet_id = document.getElementById("planetID").value
    console.log("onLoad - Request Planet ID - " + planet_id)

    fetch("/os", {
            method: "GET"
        })
        .then(function(res) {
            if (res.ok) {
                return res.json();
            }
            throw new Error('Request failed');
        }).catch(function(error) {
            console.log(error);
        })
        .then(function(data) {
            document.getElementById('hostname').innerHTML = `Pod - ${data.os} `
          //  document.getElementById('environment').innerHTML = ` Env - ${data.env}  `
        });
};



const btn = document.getElementById('submit');
if (btn) {
    btn.addEventListener('click', func);
}

function func() {
    const planet_id = document.getElementById("planetID").value
    console.log("onClick Submit - Request Planet ID - " + planet_id)

    const planet_id_num = Number(planet_id);
    if (!Number.isInteger(planet_id_num) || planet_id_num < 1 || planet_id_num > 8) {
        alert("Please enter a number from 1 - 8")
        return;
    }

    fetch("/planet", {
            method: "POST",
            body: JSON.stringify({
                id: planet_id_num
            }),
            headers: {
                "Content-type": "application/json; charset=UTF-8"
            }
        })
        .then(function(res2) {
            if (res2.ok) {
                return res2.json();
            }
            throw new Error('Request failed.');
        })
        .then(function(data) {
            if (!data || !data.name) {
                throw new Error('Planet not found');
            }

            document.getElementById('planetName').innerHTML = ` ${data.name} `

            const element = document.getElementById("planetImage");
            const image = (data.image || "").trim();
            const imageUrl = image.startsWith("http") ? image : `/images/${image}`;
            element.style.backgroundImage = `url(${imageUrl})`;

            const planet_description = ` ${data.description} `
            document.getElementById('planetDescription').innerHTML = planet_description.replace(/(.{80})/g, "$1<br>");
        })
        .catch(function(error) {
            alert("Ooops, We have 8 planets.\nSelect a number from 1 - 8")
            console.log(error);
        });

}