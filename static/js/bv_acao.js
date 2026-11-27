/* Editor de ações do BOT VENDAS — seleção compatível com navegadores móveis. */
(function () {
  "use strict";

  function atualizarCampos(select) {
    var form = select.closest("form");
    if (!form) return;

    var tipo = (select.value || "").split(":", 1)[0];
    var campoAtivo = { link: "link", msg: "msg", support: "support" }[tipo] || "";

    form.querySelectorAll("[data-campo]").forEach(function (bloco) {
      var mostrar = bloco.getAttribute("data-campo") === campoAtivo;
      bloco.hidden = !mostrar;
      bloco.style.display = mostrar ? "" : "none";
      bloco.querySelectorAll("[data-obrigatorio]").forEach(function (input) {
        input.disabled = !mostrar;
        input.required = mostrar;
      });
    });
  }

  function iniciar() {
    document.querySelectorAll("select[data-acao-select]").forEach(function (select) {
      atualizarCampos(select);
      select.addEventListener("change", function () {
        atualizarCampos(select);
      });
      /* Alguns navegadores móveis disparam input antes de change. */
      select.addEventListener("input", function () {
        atualizarCampos(select);
      });
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", iniciar, { once: true });
  } else {
    iniciar();
  }
}());
