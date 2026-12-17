
const urlForm = document.getElementById("url-form");

urlForm.addEventListener("submit", function(event) {

    event.preventDefault();

    const urlInput = document.getElementById("url-input");
    const resultMessage = document.getElementById("result-message");

    const enteredURL = urlInput.value.trim();

    if (enteredURL === "") {
        resultMessage.textContent = "Please enter a URL.";
        return;
    }

    resultMessage.textContent =
        "URL received! Backend security analysis will be added in the next lesson.";

});
