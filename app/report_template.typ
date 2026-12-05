#set page(paper: "a4", margin: 2cm)
#set text(font: "DejaVu Sans", size: 10pt)

#let data = json("report_data.json")

= Relatório Técnico de Pentest & Cadeia de Custódia
*Projeto:* #data.project \
*Ferramenta / Origem:* #data.source_tool \
*Arquivo de Evidência:* `#data.evidence_file` \
*Data de Geração (UTC):* #data.generated_at \
*Hash SHA-256:* `#data.evidence_sha256` \
*Registros Fora de Escopo Filtrados:* #data.out_of_scope_skipped

== Achados Validados (#data.findings.len())
#if data.findings.len() == 0 [
  _Nenhum achado dentro do escopo autorizado._
] else [
  #for item in data.findings [
    - *[#item.severity]* #item.title — Alvo: `#item.target`
  ]
]

#if data.at("screenshots", default: ()).len() > 0 [
  == Evidências Visuais Sanitizadas (#data.screenshots.len())
  #for sc in data.screenshots [
    === #sc.caption
    *Original:* `#sc.raw_filename` (`#sc.raw_sha256`) \
    *Sanitizado:* `#sc.redacted_filename` (`#sc.redacted_sha256`) \
    #image("images/" + sc.redacted_filename, width: 95%)
  ]
]
