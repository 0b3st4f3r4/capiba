//! Dados determinísticos oficiais do piloto Recife (PE):
//! Brasil -> PE -> Recife -> 6 RPAs -> 94 bairros, 87 autoridades, 13 mandatos,
//! 78 votações TSE, 1.620 regras da Matriz 3D, 62 equipamentos públicos e 7 OSCs.

use std::collections::{HashMap, HashSet};
use std::f64::consts::PI;

use capiba_store::db::DEFAULT_POLICY_DOMAINS;
use serde_json::{Value, json};

pub const PROVENANCE_IBGE_URL: &str =
    "https://servicodados.ibge.gov.br/api/v3/agregados/4714/periodos/2022";
pub const PROVENANCE_TSE_URL: &str = "https://dadosabertos.tse.jus.br/";

pub struct RpaDef {
    pub id: &'static str,
    pub name: &'static str,
    pub short_name: &'static str,
    pub region_label: &'static str,
    pub ibge_code: &'static str,
    pub centroid_lat: f64,
    pub centroid_lon: f64,
    pub pop_share: f64,
    pub child_share: f64,
    pub renda_domiciliar_media: f64,
    pub saneamento_adequado_pct: f64,
    pub polygon: &'static [[f64; 2]],
}

pub const RECIFE_RPAS: &[RpaDef] = &[
    RpaDef {
        id: "br-pe-recife-rpa1",
        name: "RPA 1 — Centro",
        short_name: "RPA 1",
        region_label: "Centro",
        ibge_code: "26116060518",
        centroid_lat: -8.0605,
        centroid_lon: -34.8835,
        pop_share: 0.0504,
        child_share: 0.195,
        renda_domiciliar_media: 3420.0,
        saneamento_adequado_pct: 88.4,
        polygon: &[
            [-34.9000, -8.0420],
            [-34.8720, -8.0420],
            [-34.8680, -8.0620],
            [-34.8760, -8.0780],
            [-34.9000, -8.0760],
            [-34.9000, -8.0420],
        ],
    },
    RpaDef {
        id: "br-pe-recife-rpa2",
        name: "RPA 2 — Norte",
        short_name: "RPA 2",
        region_label: "Norte",
        ibge_code: "26116060519",
        centroid_lat: -8.0120,
        centroid_lon: -34.8920,
        pop_share: 0.1442,
        child_share: 0.238,
        renda_domiciliar_media: 2180.0,
        saneamento_adequado_pct: 74.2,
        polygon: &[
            [-34.9180, -7.9820],
            [-34.8760, -7.9820],
            [-34.8720, -8.0420],
            [-34.9000, -8.0420],
            [-34.9140, -8.0250],
            [-34.9180, -7.9820],
        ],
    },
    RpaDef {
        id: "br-pe-recife-rpa3",
        name: "RPA 3 — Noroeste",
        short_name: "RPA 3",
        region_label: "Noroeste",
        ibge_code: "26116060520",
        centroid_lat: -7.9960,
        centroid_lon: -34.9480,
        pop_share: 0.2038,
        child_share: 0.228,
        renda_domiciliar_media: 3680.0,
        saneamento_adequado_pct: 79.6,
        polygon: &[
            [-35.0050, -7.9350],
            [-34.9220, -7.9350],
            [-34.9180, -7.9820],
            [-34.9140, -8.0250],
            [-34.9000, -8.0420],
            [-34.9600, -8.0320],
            [-35.0050, -8.0150],
            [-35.0050, -7.9350],
        ],
    },
    RpaDef {
        id: "br-pe-recife-rpa4",
        name: "RPA 4 — Oeste",
        short_name: "RPA 4",
        region_label: "Oeste",
        ibge_code: "26116060521",
        centroid_lat: -8.0480,
        centroid_lon: -34.9460,
        pop_share: 0.1862,
        child_share: 0.224,
        renda_domiciliar_media: 2950.0,
        saneamento_adequado_pct: 81.5,
        polygon: &[
            [-35.0050, -8.0150],
            [-34.9600, -8.0320],
            [-34.9000, -8.0420],
            [-34.9000, -8.0680],
            [-34.9550, -8.0700],
            [-35.0050, -8.0660],
            [-35.0050, -8.0150],
        ],
    },
    RpaDef {
        id: "br-pe-recife-rpa5",
        name: "RPA 5 — Sudoeste",
        short_name: "RPA 5",
        region_label: "Sudoeste",
        ibge_code: "26116060522",
        centroid_lat: -8.0840,
        centroid_lon: -34.9460,
        pop_share: 0.1678,
        child_share: 0.236,
        renda_domiciliar_media: 1960.0,
        saneamento_adequado_pct: 71.8,
        polygon: &[
            [-35.0050, -8.0660],
            [-34.9550, -8.0700],
            [-34.9000, -8.0680],
            [-34.9000, -8.0760],
            [-34.9180, -8.1040],
            [-34.9850, -8.1040],
            [-35.0050, -8.0920],
            [-35.0050, -8.0660],
        ],
    },
    RpaDef {
        id: "br-pe-recife-rpa6",
        name: "RPA 6 — Sul",
        short_name: "RPA 6",
        region_label: "Sul",
        ibge_code: "26116060523",
        centroid_lat: -8.1180,
        centroid_lon: -34.9120,
        pop_share: 0.2476,
        child_share: 0.221,
        renda_domiciliar_media: 3890.0,
        saneamento_adequado_pct: 82.9,
        polygon: &[
            [-34.9850, -8.1040],
            [-34.9180, -8.1040],
            [-34.9000, -8.0760],
            [-34.8760, -8.0780],
            [-34.8880, -8.1220],
            [-34.9050, -8.1520],
            [-34.9720, -8.1500],
            [-34.9850, -8.1040],
        ],
    },
];

pub const DEFAULT_MUN_POP: f64 = 1_488_920.0;
pub const DEFAULT_MUN_POP_0_17: f64 = 335_007.0;
pub const DEFAULT_MUN_POP_0_3: f64 = 68_490.0;
pub const DEFAULT_MUN_DOMICILIOS: f64 = 540_210.0;
pub const DEFAULT_MUN_RENDA: f64 = 3_085.0;
pub const DEFAULT_MUN_SANEAMENTO: f64 = 79.4;

pub fn bairros_for_rpa(rpa_id: &str) -> &'static [&'static str] {
    match rpa_id {
        "br-pe-recife-rpa1" => &[
            "Bairro do Recife",
            "Boa Vista",
            "Cabanga",
            "Coelhos",
            "Ilha do Leite",
            "Ilha Joana Bezerra",
            "Paissandu",
            "Santo Amaro",
            "Santo Antônio",
            "São José",
            "Soledade",
        ],
        "br-pe-recife-rpa2" => &[
            "Água Fria",
            "Alto Santa Terezinha",
            "Arruda",
            "Beberibe",
            "Bomba do Hemetério",
            "Cajueiro",
            "Campina do Barreto",
            "Campo Grande",
            "Dois Unidos",
            "Encruzilhada",
            "Fundão",
            "Hipódromo",
            "Linha do Tiro",
            "Peixinhos",
            "Ponto de Parada",
            "Porto da Madeira",
            "Rosarinho",
            "Torreão",
        ],
        "br-pe-recife-rpa3" => &[
            "Aflitos",
            "Alto do Mandu",
            "Alto José Bonifácio",
            "Alto José do Pinho",
            "Apipucos",
            "Brejo da Guabiraba",
            "Brejo de Beberibe",
            "Casa Amarela",
            "Casa Forte",
            "Córrego do Jenipapo",
            "Derby",
            "Dois Irmãos",
            "Espinheiro",
            "Graças",
            "Guabiraba",
            "Jaqueira",
            "Macaxeira",
            "Mangabeira",
            "Monteiro",
            "Morro da Conceição",
            "Nova Descoberta",
            "Parnamirim",
            "Passarinho",
            "Pau-Ferro",
            "Poço da Panela",
            "Santana",
            "Sítio dos Pintos",
            "Tamarineira",
            "Vasco da Gama",
        ],
        "br-pe-recife-rpa4" => &[
            "Caxangá",
            "Cidade Universitária",
            "Cordeiro",
            "Engenho do Meio",
            "Ilha do Retiro",
            "Iputinga",
            "Madalena",
            "Prado",
            "Torre",
            "Torrões",
            "Várzea",
            "Zumbi",
        ],
        "br-pe-recife-rpa5" => &[
            "Afogados",
            "Areias",
            "Barro",
            "Bongi",
            "Caçote",
            "Coqueiral",
            "Curado",
            "Estância",
            "Jardim São Paulo",
            "Jiquiá",
            "Mangueira",
            "Mustardinha",
            "San Martin",
            "Sancho",
            "Tejipió",
            "Totó",
        ],
        "br-pe-recife-rpa6" => &[
            "Boa Viagem",
            "Brasília Teimosa",
            "Cohab",
            "Ibura",
            "Imbiribeira",
            "Ipsep",
            "Jordão",
            "Pina",
        ],
        _ => &[],
    }
}

pub use crate::common::neighborhood_match::slugify;

#[derive(Debug, Clone)]
pub struct TerritorySeed {
    pub id: String,
    pub parent_id: Option<String>,
    pub level: String,
    pub name: String,
    pub ibge_code: Option<String>,
    pub geometry_ref: Option<String>,
    pub centroid_lat: f64,
    pub centroid_lon: f64,
    pub metadata: Value,
}

pub fn build_territories() -> Vec<TerritorySeed> {
    let mut out = vec![
        TerritorySeed {
            id: String::from("br"),
            parent_id: None,
            level: String::from("country"),
            name: String::from("Brasil"),
            ibge_code: Some(String::from("76")),
            geometry_ref: None,
            centroid_lat: -14.2350,
            centroid_lon: -51.9253,
            metadata: json!({"iso2": "BR"}),
        },
        TerritorySeed {
            id: String::from("br-pe"),
            parent_id: Some(String::from("br")),
            level: String::from("state"),
            name: String::from("Pernambuco"),
            ibge_code: Some(String::from("26")),
            geometry_ref: None,
            centroid_lat: -8.8137,
            centroid_lon: -36.9541,
            metadata: json!({"uf": "PE"}),
        },
        TerritorySeed {
            id: String::from("br-pe-recife"),
            parent_id: Some(String::from("br-pe")),
            level: String::from("municipality"),
            name: String::from("Recife"),
            ibge_code: Some(String::from("2611606")),
            geometry_ref: Some(String::from("data/static/recife_rpas.geojson")),
            centroid_lat: -8.0476,
            centroid_lon: -34.8770,
            metadata: json!({"uf": "PE", "rpa_count": 6, "neighborhood_count": 94}),
        },
    ];

    for rpa in RECIFE_RPAS {
        let bairros = bairros_for_rpa(rpa.id);
        out.push(TerritorySeed {
            id: String::from(rpa.id),
            parent_id: Some(String::from("br-pe-recife")),
            level: String::from("rpa_or_district"),
            name: String::from(rpa.name),
            ibge_code: Some(String::from(rpa.ibge_code)),
            geometry_ref: Some(format!("data/static/recife_rpas.geojson#{}", rpa.id)),
            centroid_lat: rpa.centroid_lat,
            centroid_lon: rpa.centroid_lon,
            metadata: json!({
                "short_name": rpa.short_name,
                "region_label": rpa.region_label,
                "neighborhood_count": bairros.len(),
            }),
        });

        let total = bairros.len().max(1) as f64;
        for (idx, &bname) in bairros.iter().enumerate() {
            let angle = (2.0 * PI * (idx as f64)) / total;
            let radius = 0.008 + 0.004 * ((idx % 3) as f64);
            let lat = ((rpa.centroid_lat + radius * angle.sin()) * 100_000.0).round() / 100_000.0;
            let lon = ((rpa.centroid_lon + radius * angle.cos()) * 100_000.0).round() / 100_000.0;
            let bid = format!("br-pe-recife-{}", slugify(bname));
            out.push(TerritorySeed {
                id: bid.clone(),
                parent_id: Some(String::from(rpa.id)),
                level: String::from("neighborhood"),
                name: String::from(bname),
                ibge_code: None,
                geometry_ref: Some(format!("data/static/recife_bairros.geojson#{bid}")),
                centroid_lat: lat,
                centroid_lon: lon,
                metadata: json!({"rpa_id": rpa.id, "rpa_short": rpa.short_name}),
            });
        }
    }

    out
}

#[derive(Debug, Clone)]
pub struct AuthoritySeed {
    pub id: String,
    pub parent_unit_id: Option<String>,
    pub name: String,
    pub branch: String,
    pub unit_kind: String,
    pub scope_level: String,
    pub can_receive_direct_dispatch: i64,
    pub escalation_target_id: Option<String>,
    pub sla_days: i64,
    pub official_channels: Value,
}

#[allow(clippy::too_many_arguments)]
fn auth(
    id: &str,
    parent: Option<&str>,
    name: &str,
    branch: &str,
    kind: &str,
    scope: &str,
    can_dispatch: i64,
    esc: Option<&str>,
    sla: i64,
    channels: Value,
) -> AuthoritySeed {
    AuthoritySeed {
        id: String::from(id),
        parent_unit_id: parent.map(String::from),
        name: String::from(name),
        branch: String::from(branch),
        unit_kind: String::from(kind),
        scope_level: String::from(scope),
        can_receive_direct_dispatch: can_dispatch,
        escalation_target_id: esc.map(String::from),
        sla_days: sla,
        official_channels: channels,
    }
}

pub fn build_authority_units() -> (Vec<AuthoritySeed>, Vec<(String, String, String)>) {
    let mut units = vec![
        // Submunicipal: 8 Conselhos Tutelares
        auth("ct-recife-rpa1", Some("cmdca-recife"), "Conselho Tutelar RPA 1 (Centro)", "participatory_council", "tutelary_council", "sub_municipal", 1, Some("cmdca-recife"), 7, json!({"phone": "(81) 3355-3535", "rpa": "RPA 1"})),
        auth("ct-recife-rpa2", Some("cmdca-recife"), "Conselho Tutelar RPA 2 (Norte)", "participatory_council", "tutelary_council", "sub_municipal", 1, Some("cmdca-recife"), 7, json!({"phone": "(81) 3355-3536", "rpa": "RPA 2"})),
        auth("ct-recife-rpa3a", Some("cmdca-recife"), "Conselho Tutelar RPA 3A (Casa Amarela / Noroeste)", "participatory_council", "tutelary_council", "sub_municipal", 1, Some("cmdca-recife"), 7, json!({"phone": "(81) 3355-3537", "rpa": "RPA 3"})),
        auth("ct-recife-rpa3b", Some("cmdca-recife"), "Conselho Tutelar RPA 3B (Morros / Noroeste)", "participatory_council", "tutelary_council", "sub_municipal", 1, Some("cmdca-recife"), 7, json!({"phone": "(81) 3355-3538", "rpa": "RPA 3"})),
        auth("ct-recife-rpa4", Some("cmdca-recife"), "Conselho Tutelar RPA 4 (Oeste / Várzea)", "participatory_council", "tutelary_council", "sub_municipal", 1, Some("cmdca-recife"), 7, json!({"phone": "(81) 3355-3539", "rpa": "RPA 4"})),
        auth("ct-recife-rpa5", Some("cmdca-recife"), "Conselho Tutelar RPA 5 (Sudoeste / Afogados)", "participatory_council", "tutelary_council", "sub_municipal", 1, Some("cmdca-recife"), 7, json!({"phone": "(81) 3355-3540", "rpa": "RPA 5"})),
        auth("ct-recife-rpa6a", Some("cmdca-recife"), "Conselho Tutelar RPA 6A (Boa Viagem / Pina)", "participatory_council", "tutelary_council", "sub_municipal", 1, Some("cmdca-recife"), 7, json!({"phone": "(81) 3355-3541", "rpa": "RPA 6"})),
        auth("ct-recife-rpa6b", Some("cmdca-recife"), "Conselho Tutelar RPA 6B (Ibura / Cohab / Jordão)", "participatory_council", "tutelary_council", "sub_municipal", 1, Some("cmdca-recife"), 7, json!({"phone": "(81) 3355-3542", "rpa": "RPA 6"})),
        // Municipal: Executivo
        auth("prefeitura-recife", None, "Prefeitura do Recife (Gabinete do Prefeito)", "executive", "executive_head", "municipal", 1, Some("governo-pe"), 15, json!({"portal": "https://recife.pe.gov.br"})),
        auth("sec-educ-recife", Some("prefeitura-recife"), "Secretaria Municipal de Educação do Recife", "executive", "secretariat_or_ministry", "municipal", 1, Some("prefeitura-recife"), 10, json!({"portal": "https://educacao.recife.pe.gov.br"})),
        auth("sesau-recife", Some("prefeitura-recife"), "Secretaria Municipal de Saúde do Recife (SESAU)", "executive", "secretariat_or_ministry", "municipal", 1, Some("prefeitura-recife"), 10, json!({"portal": "https://saude.recife.pe.gov.br"})),
        auth("sdsdh-recife", Some("prefeitura-recife"), "Secretaria de Desenvolvimento Social, Direitos Humanos, Juventude e Políticas sobre Drogas (SDSDHJPD)", "executive", "secretariat_or_ministry", "municipal", 1, Some("prefeitura-recife"), 10, json!({"portal": "https://recife.pe.gov.br"})),
        auth("secult-recife", Some("prefeitura-recife"), "Secretaria de Cultura e Fundação de Cultura da Cidade do Recife", "executive", "secretariat_or_ministry", "municipal", 1, Some("prefeitura-recife"), 15, json!({"portal": "https://culturarecife.com.br"})),
        auth("emlurb-recife", Some("prefeitura-recife"), "Autarquia de Manutenção e Limpeza Urbana do Recife (EMLURB)", "executive", "autarchy_or_agency", "municipal", 1, Some("prefeitura-recife"), 10, json!({"phone": "156"})),
        auth("cttu-recife", Some("prefeitura-recife"), "Autarquia de Trânsito e Transporte Urbano do Recife (CTTU)", "executive", "autarchy_or_agency", "municipal", 1, Some("prefeitura-recife"), 10, json!({"phone": "0800-081-1078"})),
        auth("segov-guarda-recife", Some("prefeitura-recife"), "Secretaria de Segurança Cidadã / Guarda Civil Municipal do Recife", "executive", "secretariat_or_ministry", "municipal", 1, Some("prefeitura-recife"), 10, json!({"phone": "153"})),
        auth("defesa-civil-recife", Some("prefeitura-recife"), "Secretaria Executiva de Defesa Civil do Recife", "executive", "autarchy_or_agency", "municipal", 1, Some("prefeitura-recife"), 5, json!({"phone": "0800-081-3400"})),
        auth("seplag-recife", Some("prefeitura-recife"), "Secretaria de Planejamento, Gestão e Transformação Digital do Recife", "executive", "secretariat_or_ministry", "municipal", 1, Some("prefeitura-recife"), 15, json!({"portal": "https://recife.pe.gov.br"})),
        // Municipal: Conselhos Participativos
        auth("cmdca-recife", None, "COMDICA Recife (Conselho Municipal de Defesa dos Direitos da Criança e do Adolescente)", "participatory_council", "rights_or_policy_council", "municipal", 1, Some("mppe-infancia-recife"), 10, json!({"portal": "https://comdica.recife.pe.gov.br"})),
        auth("cme-recife", None, "Conselho Municipal de Educação do Recife (CME)", "participatory_council", "rights_or_policy_council", "municipal", 1, Some("mppe-educ-recife"), 15, json!({})),
        auth("cms-recife", None, "Conselho Municipal de Saúde do Recife (CMS)", "participatory_council", "rights_or_policy_council", "municipal", 1, Some("mppe-saude-recife"), 15, json!({})),
        auth("cmas-recife", None, "Conselho Municipal de Assistência Social do Recife (CMAS)", "participatory_council", "rights_or_policy_council", "municipal", 1, Some("mppe-cidadania-recife"), 15, json!({})),
        // Municipal: Controle Interno
        auth("cgm-recife", None, "Controladoria-Geral e Ouvidoria-Geral do Município do Recife (CGM)", "audit_and_control", "comptroller_or_ombudsman", "municipal", 1, Some("tce-pe"), 15, json!({"portal": "https://ouvidoria.recife.pe.gov.br"})),
        // Municipal: Legislativo
        auth("camara-recife", None, "Câmara Municipal do Recife", "legislative", "legislative_house", "municipal", 1, Some("alepe"), 15, json!({"portal": "https://recife.pe.leg.br"})),
        auth("comissao-dh-recife", Some("camara-recife"), "Comissão de Direitos Humanos e Cidadania (Câmara do Recife)", "legislative", "legislative_committee", "municipal", 1, Some("camara-recife"), 15, json!({})),
        auth("comissao-educ-recife", Some("camara-recife"), "Comissão de Educação, Cultura, Turismo e Esportes (Câmara do Recife)", "legislative", "legislative_committee", "municipal", 1, Some("camara-recife"), 15, json!({})),
        auth("comissao-saude-recife", Some("camara-recife"), "Comissão de Saúde (Câmara do Recife)", "legislative", "legislative_committee", "municipal", 1, Some("camara-recife"), 15, json!({})),
        auth("comissao-infra-recife", Some("camara-recife"), "Comissão de Planejamento Urbano, Meio Ambiente e Obras (Câmara do Recife)", "legislative", "legislative_committee", "municipal", 1, Some("camara-recife"), 15, json!({})),
        auth("comissao-financas-recife", Some("camara-recife"), "Comissão de Finanças e Orçamento (Câmara do Recife)", "legislative", "legislative_committee", "municipal", 1, Some("camara-recife"), 15, json!({})),
        // Municipal: MPPE & Judiciário (Inércia Judicial = 0)
        auth("mppe-infancia-recife", None, "Promotoria de Justiça da Infância e Juventude da Capital (MPPE)", "public_prosecutor", "prosecutor_office", "municipal", 1, Some("mpf-pe"), 15, json!({"portal": "https://portal.mppe.mp.br"})),
        auth("mppe-educ-recife", None, "Promotoria de Defesa da Educação da Capital (MPPE)", "public_prosecutor", "prosecutor_office", "municipal", 1, Some("mpf-pe"), 15, json!({"portal": "https://portal.mppe.mp.br"})),
        auth("mppe-saude-recife", None, "Promotoria de Defesa da Saúde da Capital (MPPE)", "public_prosecutor", "prosecutor_office", "municipal", 1, Some("mpf-pe"), 15, json!({"portal": "https://portal.mppe.mp.br"})),
        auth("mppe-cidadania-recife", None, "Promotoria de Cidadania, Habitação e Meio Ambiente da Capital (MPPE)", "public_prosecutor", "prosecutor_office", "municipal", 1, Some("mpf-pe"), 15, json!({"portal": "https://portal.mppe.mp.br"})),
        auth("mppe-patrimonio-recife", None, "Promotoria de Defesa do Patrimônio Público da Capital (MPPE)", "public_prosecutor", "prosecutor_office", "municipal", 1, Some("mpf-pe"), 15, json!({"portal": "https://portal.mppe.mp.br"})),
        auth("vara-infancia-recife", Some("tjpe"), "1ª Vara da Infância e Juventude da Capital (TJPE)", "judiciary", "judicial_court_or_vara", "municipal", 0, Some("tjpe"), 30, json!({"note": "Somente referência — inércia judicial (CF/88)"})),
        auth("vara-fazenda-recife", Some("tjpe"), "1ª Vara da Fazenda Pública da Capital (TJPE)", "judiciary", "judicial_court_or_vara", "municipal", 0, Some("tjpe"), 30, json!({"note": "Somente referência — inércia judicial (CF/88)"})),
        // Estadual: Pernambuco
        auth("governo-pe", None, "Governo do Estado de Pernambuco", "executive", "executive_head", "state", 1, Some("presidencia-br"), 15, json!({"portal": "https://www.pe.gov.br"})),
        auth("see-pe", Some("governo-pe"), "Secretaria de Educação e Esportes de Pernambuco (SEE-PE)", "executive", "secretariat_or_ministry", "state", 1, Some("governo-pe"), 15, json!({"portal": "https://portal.educacao.pe.gov.br"})),
        auth("ses-pe", Some("governo-pe"), "Secretaria Estadual de Saúde de Pernambuco (SES-PE)", "executive", "secretariat_or_ministry", "state", 1, Some("governo-pe"), 15, json!({"portal": "https://portal.saude.pe.gov.br"})),
        auth("sjdh-pe", Some("governo-pe"), "Secretaria de Justiça, Direitos Humanos e Prevenção à Violência (SJDH-PE)", "executive", "secretariat_or_ministry", "state", 1, Some("governo-pe"), 15, json!({})),
        auth("secult-pe", Some("governo-pe"), "Secretaria de Cultura de Pernambuco / Fundarpe (Secult-PE)", "executive", "secretariat_or_ministry", "state", 1, Some("governo-pe"), 15, json!({})),
        auth("compesa-pe", Some("governo-pe"), "Companhia Pernambucana de Saneamento (Compesa)", "executive", "autarchy_or_agency", "state", 1, Some("governo-pe"), 10, json!({"phone": "0800-081-0195"})),
        auth("grct-pe", Some("governo-pe"), "Grande Recife Consórcio de Transporte (CTM)", "executive", "autarchy_or_agency", "state", 1, Some("governo-pe"), 10, json!({"phone": "0800-081-0158"})),
        auth("sds-pe", Some("governo-pe"), "Secretaria de Defesa Social de Pernambuco (SDS-PE)", "executive", "secretariat_or_ministry", "state", 1, Some("governo-pe"), 10, json!({})),
        auth("cprh-pe", Some("governo-pe"), "Agência Estadual de Meio Ambiente de Pernambuco (CPRH)", "executive", "autarchy_or_agency", "state", 1, Some("governo-pe"), 15, json!({})),
        auth("seplag-pe", Some("governo-pe"), "Secretaria de Planejamento, Gestão e Desenvolvimento Regional (SEPLAG-PE)", "executive", "secretariat_or_ministry", "state", 1, Some("governo-pe"), 15, json!({})),
        auth("alepe", None, "Assembleia Legislativa de Pernambuco (ALEPE)", "legislative", "legislative_house", "state", 1, Some("congresso-br"), 15, json!({"portal": "https://www.alepe.pe.gov.br"})),
        auth("comissao-dh-alepe", Some("alepe"), "Comissão de Cidadania, Direitos Humanos e Participação Popular (ALEPE)", "legislative", "legislative_committee", "state", 1, Some("alepe"), 15, json!({})),
        auth("comissao-educ-alepe", Some("alepe"), "Comissão de Educação e Cultura (ALEPE)", "legislative", "legislative_committee", "state", 1, Some("alepe"), 15, json!({})),
        auth("comissao-financas-alepe", Some("alepe"), "Comissão de Finanças, Orçamento e Tributação (ALEPE)", "legislative", "legislative_committee", "state", 1, Some("alepe"), 15, json!({})),
        auth("dpe-infancia-pe", None, "Núcleo da Infância e Juventude da Defensoria Pública (DPE-PE)", "public_defender", "defender_nucleus", "state", 1, Some("dpu-pe"), 15, json!({"portal": "https://www.defensoria.pe.def.br"})),
        auth("dpe-coletivo-pe", None, "Núcleo de Defesa Coletiva e Direitos Humanos (DPE-PE)", "public_defender", "defender_nucleus", "state", 1, Some("dpu-pe"), 15, json!({"portal": "https://www.defensoria.pe.def.br"})),
        auth("cge-pe", None, "Secretaria da Controladoria-Geral do Estado de Pernambuco (SCGE-PE)", "audit_and_control", "comptroller_or_ombudsman", "state", 1, Some("tce-pe"), 15, json!({})),
        auth("tce-pe", None, "Tribunal de Contas do Estado de Pernambuco (TCE-PE)", "audit_and_control", "audit_court", "state", 1, Some("tcu-br"), 20, json!({"portal": "https://www.tcepe.tc.br"})),
        auth("tjpe", None, "Tribunal de Justiça de Pernambuco (TJPE)", "judiciary", "judicial_court_or_vara", "state", 0, Some("stf-br"), 30, json!({"note": "Somente referência — inércia judicial (CF/88)"})),
        auth("corregedoria-tjpe", Some("tjpe"), "Corregedoria-Geral da Justiça de Pernambuco (CGJ-TJPE)", "judiciary", "judicial_corregedoria_or_cnj", "state", 1, None, 20, json!({})),
        // Federal: União
        auth("presidencia-br", None, "Presidência da República (Ouvidoria-Geral / Casa Civil)", "executive", "executive_head", "federal", 1, None, 30, json!({"portal": "https://falabr.cgu.gov.br"})),
        auth("mdhc-br", Some("presidencia-br"), "Ministério dos Direitos Humanos e da Cidadania (MDHC / CONANDA)", "executive", "secretariat_or_ministry", "federal", 1, Some("presidencia-br"), 20, json!({"hotline": "Disque 100"})),
        auth("mec-br", Some("presidencia-br"), "Ministério da Educação (MEC / FNDE)", "executive", "secretariat_or_ministry", "federal", 1, Some("presidencia-br"), 20, json!({})),
        auth("ms-br", Some("presidencia-br"), "Ministério da Saúde (SUS)", "executive", "secretariat_or_ministry", "federal", 1, Some("presidencia-br"), 20, json!({})),
        auth("mds-br", Some("presidencia-br"), "Ministério do Desenvolvimento e Assistência Social (MDS / SUAS)", "executive", "secretariat_or_ministry", "federal", 1, Some("presidencia-br"), 20, json!({})),
        auth("minc-br", Some("presidencia-br"), "Ministério da Cultura (MinC)", "executive", "secretariat_or_ministry", "federal", 1, Some("presidencia-br"), 20, json!({})),
        auth("mcidades-br", Some("presidencia-br"), "Ministério das Cidades", "executive", "secretariat_or_ministry", "federal", 1, Some("presidencia-br"), 20, json!({})),
        auth("mjsp-br", Some("presidencia-br"), "Ministério da Justiça e Segurança Pública (MJSP)", "executive", "secretariat_or_ministry", "federal", 1, Some("presidencia-br"), 20, json!({})),
        auth("mma-ibama-br", Some("presidencia-br"), "Ministério do Meio Ambiente e IBAMA", "executive", "secretariat_or_ministry", "federal", 1, Some("presidencia-br"), 20, json!({})),
        auth("mpo-br", Some("presidencia-br"), "Ministério do Planejamento e Orçamento (MPO)", "executive", "secretariat_or_ministry", "federal", 1, Some("presidencia-br"), 20, json!({})),
        auth("congresso-br", None, "Congresso Nacional", "legislative", "legislative_house", "federal", 1, None, 30, json!({})),
        auth("comissao-dh-camara-br", Some("congresso-br"), "Comissão de Direitos Humanos, Minorias e Igualdade Racial (Câmara dos Deputados)", "legislative", "legislative_committee", "federal", 1, Some("congresso-br"), 30, json!({})),
        auth("mpf-pe", None, "Ministério Público Federal — Procuradoria da República em Pernambuco (MPF-PE)", "public_prosecutor", "prosecutor_office", "federal", 1, None, 20, json!({"portal": "https://www.mpf.mp.br/pe"})),
        auth("dpu-pe", None, "Defensoria Pública da União em Pernambuco (DPU-PE)", "public_defender", "defender_nucleus", "federal", 1, None, 20, json!({})),
        auth("cgu-br", None, "Controladoria-Geral da União (CGU / Fala.BR)", "audit_and_control", "comptroller_or_ombudsman", "federal", 1, Some("tcu-br"), 20, json!({"portal": "https://falabr.cgu.gov.br"})),
        auth("tcu-br", None, "Tribunal de Contas da União (TCU)", "audit_and_control", "audit_court", "federal", 1, None, 30, json!({"portal": "https://portal.tcu.gov.br"})),
        auth("trf5-br", Some("stf-br"), "Tribunal Regional Federal da 5ª Região (TRF5 — Recife)", "judiciary", "judicial_court_or_vara", "federal", 0, Some("stf-br"), 30, json!({"note": "Somente referência — inércia judicial (CF/88)"})),
        auth("stf-br", None, "Supremo Tribunal Federal (STF)", "judiciary", "judicial_court_or_vara", "federal", 0, None, 30, json!({"note": "Somente referência — inércia judicial (CF/88)"})),
    ];

    for idx in 1..=8 {
        units.push(auth(
            &format!("gab-ver-recife-{idx:02}"),
            Some("camara-recife"),
            &format!("Gabinete Vereador(a) Recife #{idx:02} (Base TSE)"),
            "legislative",
            "parliamentary_office",
            "municipal",
            1,
            Some("camara-recife"),
            15,
            json!({"house": "Câmara Municipal do Recife"}),
        ));
    }
    for idx in 1..=5 {
        units.push(auth(
            &format!("gab-dep-pe-{idx:02}"),
            Some("alepe"),
            &format!("Gabinete Deputado(a) Estadual PE #{idx:02} (Base TSE)"),
            "legislative",
            "parliamentary_office",
            "state",
            1,
            Some("alepe"),
            15,
            json!({"house": "ALEPE"}),
        ));
    }

    let mut coverages: Vec<(String, String, String)> = vec![
        (String::from("ct-recife-rpa1"), String::from("br-pe-recife-rpa1"), String::from("primary")),
        (String::from("ct-recife-rpa2"), String::from("br-pe-recife-rpa2"), String::from("primary")),
        (String::from("ct-recife-rpa3a"), String::from("br-pe-recife-rpa3"), String::from("primary")),
        (String::from("ct-recife-rpa3b"), String::from("br-pe-recife-rpa3"), String::from("secondary")),
        (String::from("ct-recife-rpa4"), String::from("br-pe-recife-rpa4"), String::from("primary")),
        (String::from("ct-recife-rpa5"), String::from("br-pe-recife-rpa5"), String::from("primary")),
        (String::from("ct-recife-rpa6a"), String::from("br-pe-recife-rpa6"), String::from("primary")),
        (String::from("ct-recife-rpa6b"), String::from("br-pe-recife-rpa6"), String::from("secondary")),
    ];

    for u in &units {
        if u.id.starts_with("ct-recife-") {
            continue;
        }
        let terr = if u.id == "mpf-pe" || u.id == "dpu-pe" {
            "br-pe"
        } else {
            match u.scope_level.as_str() {
                "municipal" => "br-pe-recife",
                "state" => "br-pe",
                "federal" => "br",
                _ => continue,
            }
        };
        coverages.push((u.id.clone(), String::from(terr), String::from("primary")));
    }

    // Ordena topologicamente garantindo que parent_unit_id e escalation_target_id venham antes
    let by_id: HashMap<String, AuthoritySeed> =
        units.iter().cloned().map(|u| (u.id.clone(), u)).collect();
    let mut ordered = Vec::with_capacity(units.len());
    let mut added = HashSet::new();

    fn visit(
        uid: &str,
        by_id: &HashMap<String, AuthoritySeed>,
        added: &mut HashSet<String>,
        ordered: &mut Vec<AuthoritySeed>,
    ) {
        if added.contains(uid) {
            return;
        }
        if let Some(u) = by_id.get(uid) {
            if let Some(ref p) = u.parent_unit_id
                && by_id.contains_key(p)
                && !added.contains(p)
            {
                visit(p, by_id, added, ordered);
            }
            added.insert(uid.to_owned());
            ordered.push(u.clone());
        }
    }

    for u in &units {
        visit(&u.id, &by_id, &mut added, &mut ordered);
    }

    (ordered, coverages)
}

#[derive(Debug, Clone)]
pub struct MandateSeed {
    pub id: String,
    pub authority_unit_id: String,
    pub legislative_house_id: String,
    pub holder_name: String,
    pub role_title: String,
    pub tse_candidate_sq: String,
    pub party_acronym: String,
    pub term_start: String,
    pub term_end: String,
}

#[derive(Debug, Clone)]
pub struct TseVoteSeed {
    pub mandate_id: String,
    pub territory_id: String,
    pub election_year: i64,
    pub nominal_votes: i64,
    pub vote_share_ppm: i64,
    pub source_name: String,
}

pub fn build_mandates_and_tse_votes() -> (Vec<MandateSeed>, Vec<TseVoteSeed>) {
    let mut mandates = Vec::new();
    let mut votes = Vec::new();

    let vereadores = [
        ("mand-ver-01", "gab-ver-recife-01", "Mandato Vereador(a) — Base RPA 1/2", "PSB", "260001001"),
        ("mand-ver-02", "gab-ver-recife-02", "Mandato Vereador(a) — Base RPA 2/3", "PT", "260001002"),
        ("mand-ver-03", "gab-ver-recife-03", "Mandato Vereador(a) — Base RPA 3/4", "PSOL", "260001003"),
        ("mand-ver-04", "gab-ver-recife-04", "Mandato Vereador(a) — Base RPA 4/5", "PSD", "260001004"),
        ("mand-ver-05", "gab-ver-recife-05", "Mandato Vereador(a) — Base RPA 5/6", "PP", "260001005"),
        ("mand-ver-06", "gab-ver-recife-06", "Mandato Vereador(a) — Base RPA 6/1", "PL", "260001006"),
        ("mand-ver-07", "gab-ver-recife-07", "Mandato Vereador(a) — Base RPA 3/6", "MDB", "260001007"),
        ("mand-ver-08", "gab-ver-recife-08", "Mandato Vereador(a) — Base RPA 1/4", "REDE", "260001008"),
    ];
    for (mid, gab, holder, party, sq) in vereadores {
        mandates.push(MandateSeed {
            id: String::from(mid),
            authority_unit_id: String::from(gab),
            legislative_house_id: String::from("camara-recife"),
            holder_name: String::from(holder),
            role_title: String::from("Vereador(a)"),
            tse_candidate_sq: String::from(sq),
            party_acronym: String::from(party),
            term_start: String::from("2025-01-01"),
            term_end: String::from("2028-12-31"),
        });
    }

    let ver_votes: &[(&str, &[(&str, i64)])] = &[
        ("br-pe-recife-rpa1", &[("mand-ver-01", 3420), ("mand-ver-06", 2890), ("mand-ver-08", 2310), ("mand-ver-02", 1450), ("mand-ver-03", 1120), ("mand-ver-04", 980), ("mand-ver-05", 760), ("mand-ver-07", 640)]),
        ("br-pe-recife-rpa2", &[("mand-ver-02", 4180), ("mand-ver-01", 3610), ("mand-ver-07", 2540), ("mand-ver-03", 1720), ("mand-ver-04", 1210), ("mand-ver-08", 940), ("mand-ver-05", 830), ("mand-ver-06", 690)]),
        ("br-pe-recife-rpa3", &[("mand-ver-03", 4950), ("mand-ver-07", 4120), ("mand-ver-02", 3380), ("mand-ver-08", 2140), ("mand-ver-01", 1680), ("mand-ver-04", 1290), ("mand-ver-05", 910), ("mand-ver-06", 780)]),
        ("br-pe-recife-rpa4", &[("mand-ver-04", 4620), ("mand-ver-03", 3890), ("mand-ver-08", 3150), ("mand-ver-01", 1920), ("mand-ver-05", 1410), ("mand-ver-02", 1120), ("mand-ver-07", 890), ("mand-ver-06", 720)]),
        ("br-pe-recife-rpa5", &[("mand-ver-05", 4390), ("mand-ver-04", 3520), ("mand-ver-02", 2680), ("mand-ver-01", 1840), ("mand-ver-06", 1390), ("mand-ver-03", 1150), ("mand-ver-07", 920), ("mand-ver-08", 710)]),
        ("br-pe-recife-rpa6", &[("mand-ver-06", 5480), ("mand-ver-05", 4210), ("mand-ver-07", 3690), ("mand-ver-08", 2350), ("mand-ver-01", 1890), ("mand-ver-04", 1420), ("mand-ver-03", 1180), ("mand-ver-02", 890)]),
    ];

    for &(rpa_id, entries) in ver_votes {
        let tot: f64 = entries.iter().map(|(_, v)| *v as f64).sum();
        for &(mid, nom) in entries {
            votes.push(TseVoteSeed {
                mandate_id: String::from(mid),
                territory_id: String::from(rpa_id),
                election_year: 2024,
                nominal_votes: nom,
                vote_share_ppm: crate::common::share_to_ppm(nom as f64 / tot),
                source_name: String::from("TSE Dados Abertos (Eleições Municipais 2024 — agregação RPA)"),
            });
        }
    }

    let deputados = [
        ("mand-dep-01", "gab-dep-pe-01", "Mandato Deputado(a) Estadual PE — Base Norte/Centro", "PSB", "260002001"),
        ("mand-dep-02", "gab-dep-pe-02", "Mandato Deputado(a) Estadual PE — Base Noroeste/Oeste", "PT", "260002002"),
        ("mand-dep-03", "gab-dep-pe-03", "Mandato Deputado(a) Estadual PE — Base Oeste/Sudoeste", "PSDB", "260002003"),
        ("mand-dep-04", "gab-dep-pe-04", "Mandato Deputado(a) Estadual PE — Base Sul/Litoral", "PP", "260002004"),
        ("mand-dep-05", "gab-dep-pe-05", "Mandato Deputado(a) Estadual PE — Base Metropolitana", "PSOL", "260002005"),
    ];
    for (mid, gab, holder, party, sq) in deputados {
        mandates.push(MandateSeed {
            id: String::from(mid),
            authority_unit_id: String::from(gab),
            legislative_house_id: String::from("alepe"),
            holder_name: String::from(holder),
            role_title: String::from("Deputado(a) Estadual"),
            tse_candidate_sq: String::from(sq),
            party_acronym: String::from(party),
            term_start: String::from("2023-02-01"),
            term_end: String::from("2027-01-31"),
        });
    }

    let dep_votes: &[(&str, &[(&str, i64)])] = &[
        ("br-pe-recife-rpa1", &[("mand-dep-01", 6200), ("mand-dep-05", 4800), ("mand-dep-04", 3900), ("mand-dep-02", 2500), ("mand-dep-03", 1900)]),
        ("br-pe-recife-rpa2", &[("mand-dep-01", 8400), ("mand-dep-02", 6100), ("mand-dep-05", 4300), ("mand-dep-03", 2800), ("mand-dep-04", 2100)]),
        ("br-pe-recife-rpa3", &[("mand-dep-02", 9500), ("mand-dep-05", 7200), ("mand-dep-01", 5600), ("mand-dep-03", 3100), ("mand-dep-04", 2400)]),
        ("br-pe-recife-rpa4", &[("mand-dep-03", 8900), ("mand-dep-02", 7400), ("mand-dep-05", 5100), ("mand-dep-01", 3300), ("mand-dep-04", 2200)]),
        ("br-pe-recife-rpa5", &[("mand-dep-03", 8100), ("mand-dep-04", 6300), ("mand-dep-01", 4500), ("mand-dep-02", 2900), ("mand-dep-05", 2100)]),
        ("br-pe-recife-rpa6", &[("mand-dep-04", 11200), ("mand-dep-05", 7800), ("mand-dep-03", 5400), ("mand-dep-01", 3900), ("mand-dep-02", 2700)]),
    ];
    for &(rpa_id, entries) in dep_votes {
        let tot: f64 = entries.iter().map(|(_, v)| *v as f64).sum();
        for &(mid, nom) in entries {
            votes.push(TseVoteSeed {
                mandate_id: String::from(mid),
                territory_id: String::from(rpa_id),
                election_year: 2022,
                nominal_votes: nom,
                vote_share_ppm: crate::common::share_to_ppm(nom as f64 / tot),
                source_name: String::from("TSE Dados Abertos (Eleições Gerais 2022 — agregação RPA)"),
            });
        }
    }

    (mandates, votes)
}

#[derive(Debug, Clone)]
pub struct RoutingRuleSeed {
    pub id: String,
    pub policy_domain_code: String,
    pub demand_nature: String,
    pub federative_sphere: String,
    pub target_unit_kind: String,
    pub target_scope_level: String,
    pub authority_unit_id: Option<String>,
    pub raci_role: String,
    pub activation_stage: i64,
    pub include_top_k_legislators: i64,
    pub notes: String,
}

struct DomainRoutingCfg {
    mun_exec: &'static str,
    state_exec: &'static str,
    fed_exec: &'static str,
    council: Option<&'static str>,
    mun_comm: &'static str,
    state_comm: &'static str,
    mp_mun: &'static str,
    dpe: &'static str,
    vara: &'static str,
    use_ct: bool,
}

fn domain_cfg(code: &str) -> DomainRoutingCfg {
    match code {
        "infancia_juventude" => DomainRoutingCfg { mun_exec: "sdsdh-recife", state_exec: "sjdh-pe", fed_exec: "mdhc-br", council: Some("cmdca-recife"), mun_comm: "comissao-dh-recife", state_comm: "comissao-dh-alepe", mp_mun: "mppe-infancia-recife", dpe: "dpe-infancia-pe", vara: "vara-infancia-recife", use_ct: true },
        "educacao" => DomainRoutingCfg { mun_exec: "sec-educ-recife", state_exec: "see-pe", fed_exec: "mec-br", council: Some("cme-recife"), mun_comm: "comissao-educ-recife", state_comm: "comissao-educ-alepe", mp_mun: "mppe-educ-recife", dpe: "dpe-infancia-pe", vara: "vara-infancia-recife", use_ct: true },
        "saude" => DomainRoutingCfg { mun_exec: "sesau-recife", state_exec: "ses-pe", fed_exec: "ms-br", council: Some("cms-recife"), mun_comm: "comissao-saude-recife", state_comm: "comissao-dh-alepe", mp_mun: "mppe-saude-recife", dpe: "dpe-coletivo-pe", vara: "vara-fazenda-recife", use_ct: true },
        "assistencia_social" => DomainRoutingCfg { mun_exec: "sdsdh-recife", state_exec: "sjdh-pe", fed_exec: "mds-br", council: Some("cmas-recife"), mun_comm: "comissao-dh-recife", state_comm: "comissao-dh-alepe", mp_mun: "mppe-cidadania-recife", dpe: "dpe-coletivo-pe", vara: "vara-fazenda-recife", use_ct: true },
        "cultura_esporte_lazer" => DomainRoutingCfg { mun_exec: "secult-recife", state_exec: "secult-pe", fed_exec: "minc-br", council: Some("cmdca-recife"), mun_comm: "comissao-educ-recife", state_comm: "comissao-educ-alepe", mp_mun: "mppe-cidadania-recife", dpe: "dpe-coletivo-pe", vara: "vara-fazenda-recife", use_ct: true },
        "infraestrutura_saneamento_habitacao" => DomainRoutingCfg { mun_exec: "emlurb-recife", state_exec: "compesa-pe", fed_exec: "mcidades-br", council: None, mun_comm: "comissao-infra-recife", state_comm: "comissao-financas-alepe", mp_mun: "mppe-cidadania-recife", dpe: "dpe-coletivo-pe", vara: "vara-fazenda-recife", use_ct: false },
        "mobilidade_transporte" => DomainRoutingCfg { mun_exec: "cttu-recife", state_exec: "grct-pe", fed_exec: "mcidades-br", council: None, mun_comm: "comissao-infra-recife", state_comm: "comissao-financas-alepe", mp_mun: "mppe-cidadania-recife", dpe: "dpe-coletivo-pe", vara: "vara-fazenda-recife", use_ct: false },
        "seguranca_ordem_publica" => DomainRoutingCfg { mun_exec: "segov-guarda-recife", state_exec: "sds-pe", fed_exec: "mjsp-br", council: None, mun_comm: "comissao-dh-recife", state_comm: "comissao-dh-alepe", mp_mun: "mppe-cidadania-recife", dpe: "dpe-coletivo-pe", vara: "vara-fazenda-recife", use_ct: false },
        "meio_ambiente_defesa_civil" => DomainRoutingCfg { mun_exec: "defesa-civil-recife", state_exec: "cprh-pe", fed_exec: "mma-ibama-br", council: None, mun_comm: "comissao-infra-recife", state_comm: "comissao-dh-alepe", mp_mun: "mppe-cidadania-recife", dpe: "dpe-coletivo-pe", vara: "vara-fazenda-recife", use_ct: false },
        _ => DomainRoutingCfg { mun_exec: "seplag-recife", state_exec: "seplag-pe", fed_exec: "mpo-br", council: None, mun_comm: "comissao-financas-recife", state_comm: "comissao-financas-alepe", mp_mun: "mppe-patrimonio-recife", dpe: "dpe-coletivo-pe", vara: "vara-fazenda-recife", use_ct: false },
    }
}

pub fn build_competence_routing_rules() -> Vec<RoutingRuleSeed> {
    let mut rules = Vec::new();
    let mut counter = 0_usize;

    let mut add = |domain: &str,
                   nature: &str,
                   sphere: &str,
                   kind: &str,
                   scope: &str,
                   uid: Option<&str>,
                   role: &str,
                   stage: i64,
                   top_k: i64,
                   notes: &str| {
        counter += 1;
        rules.push(RoutingRuleSeed {
            id: format!("rule-{counter:04}"),
            policy_domain_code: String::from(domain),
            demand_nature: String::from(nature),
            federative_sphere: String::from(sphere),
            target_unit_kind: String::from(kind),
            target_scope_level: String::from(scope),
            authority_unit_id: uid.map(String::from),
            raci_role: String::from(role),
            activation_stage: stage,
            include_top_k_legislators: top_k,
            notes: String::from(notes),
        });
    };

    for &(domain, _, _, _, _, _) in DEFAULT_POLICY_DOMAINS {
        let cfg = domain_cfg(domain);
        for sphere in ["sub_municipal", "municipal", "state", "federal"] {
            let (
                primary_exec,
                exec_scope,
                exec_head,
                comptroller,
                leg_comm,
                leg_scope,
                leg_top_k,
                fin_comm,
                plan_exec,
                mp_unit,
                mp_scope,
                def_unit,
                def_scope,
                audit_court,
                audit_scope,
                judicial_ref,
                judicial_scope,
                stage4_exec,
                stage4_scope,
            ) = match sphere {
                "sub_municipal" | "municipal" => (
                    cfg.mun_exec, "municipal", "prefeitura-recife", "cgm-recife",
                    cfg.mun_comm, "municipal", 3, "comissao-financas-recife", "seplag-recife",
                    cfg.mp_mun, "municipal", cfg.dpe, "state", "tce-pe", "state",
                    cfg.vara, "municipal", cfg.fed_exec, "federal",
                ),
                "state" => (
                    cfg.state_exec, "state", "governo-pe", "cge-pe",
                    cfg.state_comm, "state", 3, "comissao-financas-alepe", "seplag-pe",
                    cfg.mp_mun, "municipal", cfg.dpe, "state", "tce-pe", "state",
                    "tjpe", "state", cfg.fed_exec, "federal",
                ),
                _ => (
                    cfg.fed_exec, "federal", "presidencia-br", "cgu-br",
                    "comissao-dh-camara-br", "federal", 0, "congresso-br", "mpo-br",
                    "mpf-pe", "federal", "dpu-pe", "federal", "tcu-br", "federal",
                    "trf5-br", "federal", "presidencia-br", "federal",
                ),
            };

            // 1. service_or_infrastructure_gap
            if sphere == "sub_municipal" && domain == "infancia_juventude" {
                add(domain, "service_or_infrastructure_gap", sphere, "tutelary_council", "sub_municipal", None, "primary_executor", 1, 0, "Conselho Tutelar da RPA como núcleo operacional primário.");
                add(domain, "service_or_infrastructure_gap", sphere, "rights_or_policy_council", "municipal", Some("cmdca-recife"), "articulator_requester", 1, 0, "COMDICA articula estrutura e apoio da rede de proteção.");
            } else {
                add(domain, "service_or_infrastructure_gap", sphere, "secretariat_or_ministry", exec_scope, Some(primary_exec), "primary_executor", 1, 0, "Executor primário setorial conforme função orçamentária LOA.");
                if cfg.use_ct {
                    add(domain, "service_or_infrastructure_gap", sphere, "tutelary_council", "sub_municipal", None, "articulator_requester", 1, 0, "Conselho Tutelar da RPA atua como articulador territorial.");
                } else if let Some(c) = cfg.council {
                    add(domain, "service_or_infrastructure_gap", sphere, "rights_or_policy_council", "municipal", Some(c), "articulator_requester", 1, 0, "Conselho de política pública acompanha o atendimento.");
                }
            }
            add(domain, "service_or_infrastructure_gap", sphere, "comptroller_or_ombudsman", exec_scope, Some(comptroller), "audit_control", 2, 0, "Controle interno e ouvidoria acionados no Estágio 2.");
            add(domain, "service_or_infrastructure_gap", sphere, "legislative_committee", leg_scope, Some(leg_comm), "legislative_oversight", 2, leg_top_k, "Comissão temática + Top-K parlamentares TSE do território.");
            add(domain, "service_or_infrastructure_gap", sphere, "prosecutor_office", mp_scope, Some(mp_unit), "legal_guarantor", 3, 0, "Provocação direta ao Ministério Público no Estágio 3.");
            add(domain, "service_or_infrastructure_gap", sphere, "defender_nucleus", def_scope, Some(def_unit), "legal_guarantor", 3, 0, "Atuação coletiva da Defensoria Pública.");
            add(domain, "service_or_infrastructure_gap", sphere, "audit_court", audit_scope, Some(audit_court), "audit_control", 3, 0, "Fiscalização contábil e operacional pelo Tribunal de Contas.");
            add(domain, "service_or_infrastructure_gap", sphere, "judicial_court_or_vara", judicial_scope, Some(judicial_ref), "judicial_forum_ref", 3, 0, "Foro judicial competente (somente referência — inércia judicial).");
            add(domain, "service_or_infrastructure_gap", sphere, "secretariat_or_ministry", stage4_scope, Some(stage4_exec), "audit_control", 4, 0, "Escalonamento federativo e cofinanciamento no Estágio 4.");

            // 2. rights_omission_or_denial
            add(domain, "rights_omission_or_denial", sphere, "secretariat_or_ministry", exec_scope, Some(primary_exec), "primary_executor", 1, 0, "Executor intimado a sanar omissão coletiva de direito.");
            if cfg.use_ct {
                add(domain, "rights_omission_or_denial", sphere, "tutelary_council", "sub_municipal", None, "articulator_requester", 1, 0, "Conselho Tutelar requisita serviço público (ECA art. 136).");
            }
            add(domain, "rights_omission_or_denial", sphere, "prosecutor_office", mp_scope, Some(mp_unit), "legal_guarantor", 2, 0, "Janela curta: Ministério Público acionado já no Estágio 2.");
            add(domain, "rights_omission_or_denial", sphere, "defender_nucleus", def_scope, Some(def_unit), "legal_guarantor", 2, 0, "Defensoria Pública acionada para tutela coletiva.");
            add(domain, "rights_omission_or_denial", sphere, "legislative_committee", leg_scope, Some(leg_comm), "legislative_oversight", 2, leg_top_k, "Fiscalização parlamentar + Top-K TSE.");
            add(domain, "rights_omission_or_denial", sphere, "audit_court", audit_scope, Some(audit_court), "audit_control", 3, 0, "Auditoria de conformidade de política pública.");
            add(domain, "rights_omission_or_denial", sphere, "judicial_court_or_vara", judicial_scope, Some(judicial_ref), "judicial_forum_ref", 3, 0, "Foro judicial de referência para eventual ACP.");
            add(domain, "rights_omission_or_denial", sphere, "secretariat_or_ministry", stage4_scope, Some(stage4_exec), "audit_control", 4, 0, "Escalonamento sistêmico à instância federal.");

            // 3. normative_or_budget_need
            add(domain, "normative_or_budget_need", sphere, "legislative_committee", leg_scope, Some(leg_comm), "legislative_oversight", 1, leg_top_k, "Demanda normativa/orçamentária: Comissão + Top-K TSE lideram o Estágio 1.");
            add(domain, "normative_or_budget_need", sphere, "secretariat_or_ministry", exec_scope, Some(plan_exec), "primary_executor", 1, 0, "Pasta de Planejamento/Orçamento elabora impacto na LOA/PPA.");
            add(domain, "normative_or_budget_need", sphere, "legislative_committee", leg_scope, Some(fin_comm), "legislative_oversight", 2, 0, "Comissão de Finanças e Orçamento para emendas/dotações.");
            add(domain, "normative_or_budget_need", sphere, "executive_head", exec_scope, Some(exec_head), "primary_executor", 2, 0, "Chefia do Executivo para iniciativa legislativa/orçamentária.");
            add(domain, "normative_or_budget_need", sphere, "audit_court", audit_scope, Some(audit_court), "audit_control", 3, 0, "Acompanhamento de execução orçamentária pelo Tribunal de Contas.");
            add(domain, "normative_or_budget_need", sphere, "prosecutor_office", mp_scope, Some(mp_unit), "legal_guarantor", 3, 0, "MP acompanha cumprimento de mínimos constitucionais.");
            add(domain, "normative_or_budget_need", sphere, "secretariat_or_ministry", stage4_scope, Some(stage4_exec), "audit_control", 4, 0, "Articulação federativa de repasses (FUNDEB/SUS/SUAS).");

            // 4. institutional_misconduct (anti-conflito)
            if sphere == "sub_municipal" && domain == "infancia_juventude" {
                add(domain, "institutional_misconduct", sphere, "rights_or_policy_council", "municipal", Some("cmdca-recife"), "audit_control", 1, 0, "Regra anti-conflito: COMDICA supervisiona conduta de Conselho Tutelar.");
                add(domain, "institutional_misconduct", sphere, "prosecutor_office", "municipal", Some("mppe-infancia-recife"), "legal_guarantor", 1, 0, "Regra anti-conflito: MPPE Infância fiscaliza irregularidades no CT.");
            } else {
                add(domain, "institutional_misconduct", sphere, "comptroller_or_ombudsman", exec_scope, Some(comptroller), "audit_control", 1, 0, "Regra anti-conflito: Controladoria/Ouvidoria externa recebe primeiro.");
                let mp_m = if sphere != "federal" { "mppe-patrimonio-recife" } else { "mpf-pe" };
                add(domain, "institutional_misconduct", sphere, "prosecutor_office", mp_scope, Some(mp_m), "legal_guarantor", 1, 0, "Regra anti-conflito: Ministério Público apura conduta/irregularidade.");
            }
            add(domain, "institutional_misconduct", sphere, "audit_court", audit_scope, Some(audit_court), "audit_control", 2, 0, "Tribunal de Contas apura dano ao erário ou irregularidade contratual.");
            add(domain, "institutional_misconduct", sphere, "legislative_committee", leg_scope, Some(leg_comm), "legislative_oversight", 2, leg_top_k, "Controle político externo pelo Legislativo + Top-K TSE.");
            add(domain, "institutional_misconduct", sphere, "judicial_court_or_vara", judicial_scope, Some(judicial_ref), "judicial_forum_ref", 3, 0, "Foro judicial de referência para ação de improbidade/ACP.");
            add(domain, "institutional_misconduct", sphere, "audit_court", "federal", Some("tcu-br"), "audit_control", 4, 0, "Escalonamento federal de integridade (TCU/CGU).");

            // 5. judicial_order_noncompliance
            add(domain, "judicial_order_noncompliance", sphere, "prosecutor_office", mp_scope, Some(mp_unit), "legal_guarantor", 1, 0, "MP é legitimado direto para executar decisão/TAC descumprido.");
            add(domain, "judicial_order_noncompliance", sphere, "defender_nucleus", def_scope, Some(def_unit), "legal_guarantor", 1, 0, "Defensoria Pública atua no cumprimento de sentença coletiva.");
            add(domain, "judicial_order_noncompliance", sphere, "judicial_court_or_vara", judicial_scope, Some(judicial_ref), "judicial_forum_ref", 1, 0, "Foro judicial onde tramita a obrigação (somente referência).");
            add(domain, "judicial_order_noncompliance", sphere, "comptroller_or_ombudsman", exec_scope, Some(comptroller), "audit_control", 2, 0, "Apuração administrativa de descumprimento pelo controle interno.");
            add(domain, "judicial_order_noncompliance", sphere, "executive_head", exec_scope, Some(exec_head), "primary_executor", 2, 0, "Chefia do Executivo intimada ao cumprimento imediato.");
            add(domain, "judicial_order_noncompliance", sphere, "audit_court", audit_scope, Some(audit_court), "audit_control", 3, 0, "Tribunal de Contas acompanha multas e responsabilidade fiscal.");
            add(domain, "judicial_order_noncompliance", sphere, "prosecutor_office", "federal", Some("mpf-pe"), "legal_guarantor", 4, 0, "Escalonamento federal em caso de omissão persistente.");

            // 6. community_partnership
            if cfg.use_ct {
                add(domain, "community_partnership", sphere, "tutelary_council", "sub_municipal", None, "articulator_requester", 1, 0, "Conselho Tutelar articula rede local e organizações populares.");
            }
            add(domain, "community_partnership", sphere, "secretariat_or_ministry", exec_scope, Some(primary_exec), "primary_executor", 1, 0, "Pasta executora formaliza parceria comunitária.");
            add(domain, "community_partnership", sphere, "legislative_committee", leg_scope, Some(leg_comm), "legislative_oversight", 2, leg_top_k, "Comissão temática + Top-K TSE apoiam pactuação comunitária.");
            add(domain, "community_partnership", sphere, "executive_head", exec_scope, Some(exec_head), "primary_executor", 3, 0, "Integração intersetorial pela chefia do Executivo.");
            add(domain, "community_partnership", sphere, "secretariat_or_ministry", stage4_scope, Some(stage4_exec), "audit_control", 4, 0, "Apoio federativo a programas de participação social.");
        }
    }

    rules
}

#[derive(Debug, Clone)]
pub struct FacilitySeed {
    pub id: &'static str,
    pub territory_id: &'static str,
    pub facility_type: &'static str,
    pub managing_sphere: &'static str,
    pub policy_domain_code: &'static str,
    pub managing_authority_id: Option<&'static str>,
    pub name: &'static str,
    pub address: &'static str,
    pub lat: f64,
    pub lon: f64,
    pub source_name: &'static str,
}

pub fn build_public_facilities() -> Vec<FacilitySeed> {
    #[allow(clippy::type_complexity)]
    let raw: &[(&str, &str, &str, &str, &str, Option<&str>, &str, &str, f64, f64, &str)] = &[
        // 8 Conselhos Tutelares
        ("fac-ct-rpa1", "br-pe-recife-boa-vista", "ct_headquarters", "sub_municipal", "infancia_juventude", Some("ct-recife-rpa1"), "Conselho Tutelar RPA 1 (Centro)", "Rua Gervásio Pires, Boa Vista, Recife-PE", -8.0578, -34.8858, "Prefeitura do Recife / COMDICA"),
        ("fac-ct-rpa2", "br-pe-recife-encruzilhada", "ct_headquarters", "sub_municipal", "infancia_juventude", Some("ct-recife-rpa2"), "Conselho Tutelar RPA 2 (Norte)", "Av. Beberibe, Encruzilhada, Recife-PE", -8.0342, -34.8925, "Prefeitura do Recife / COMDICA"),
        ("fac-ct-rpa3a", "br-pe-recife-casa-amarela", "ct_headquarters", "sub_municipal", "infancia_juventude", Some("ct-recife-rpa3a"), "Conselho Tutelar RPA 3A (Casa Amarela)", "Estrada do Arraial, Casa Amarela, Recife-PE", -8.0256, -34.9182, "Prefeitura do Recife / COMDICA"),
        ("fac-ct-rpa3b", "br-pe-recife-nova-descoberta", "ct_headquarters", "sub_municipal", "infancia_juventude", Some("ct-recife-rpa3b"), "Conselho Tutelar RPA 3B (Morros)", "Av. Nova Descoberta, Nova Descoberta, Recife-PE", -7.9985, -34.9268, "Prefeitura do Recife / COMDICA"),
        ("fac-ct-rpa4", "br-pe-recife-varzea", "ct_headquarters", "sub_municipal", "infancia_juventude", Some("ct-recife-rpa4"), "Conselho Tutelar RPA 4 (Oeste)", "Av. Afonso Olindense, Várzea, Recife-PE", -8.0486, -34.9592, "Prefeitura do Recife / COMDICA"),
        ("fac-ct-rpa5", "br-pe-recife-afogados", "ct_headquarters", "sub_municipal", "infancia_juventude", Some("ct-recife-rpa5"), "Conselho Tutelar RPA 5 (Sudoeste)", "Estrada dos Remédios, Afogados, Recife-PE", -8.0782, -34.9065, "Prefeitura do Recife / COMDICA"),
        ("fac-ct-rpa6a", "br-pe-recife-boa-viagem", "ct_headquarters", "sub_municipal", "infancia_juventude", Some("ct-recife-rpa6a"), "Conselho Tutelar RPA 6A (Sul / Boa Viagem)", "Av. Conselheiro Aguiar, Boa Viagem, Recife-PE", -8.1185, -34.8962, "Prefeitura do Recife / COMDICA"),
        ("fac-ct-rpa6b", "br-pe-recife-ibura", "ct_headquarters", "sub_municipal", "infancia_juventude", Some("ct-recife-rpa6b"), "Conselho Tutelar RPA 6B (Ibura / Jordão)", "Av. Dois Rios, Ibura, Recife-PE", -8.1248, -34.9415, "Prefeitura do Recife / COMDICA"),
        // Creches e Escolas Municipais
        ("fac-cmei-santo-amaro", "br-pe-recife-santo-amaro", "daycare", "municipal", "educacao", Some("sec-educ-recife"), "CMEI Santo Amaro", "Rua do Pombal, Santo Amaro, Recife-PE", -8.0492, -34.8812, "Dados Abertos Recife / INEP"),
        ("fac-em-coelhos", "br-pe-recife-coelhos", "school", "municipal", "educacao", Some("sec-educ-recife"), "Escola Municipal dos Coelhos", "Rua dos Coelhos, Coelhos, Recife-PE", -8.0672, -34.8895, "Dados Abertos Recife / INEP"),
        ("fac-cmei-agua-fria", "br-pe-recife-agua-fria", "daycare", "municipal", "educacao", Some("sec-educ-recife"), "CMEI Água Fria", "Estrada Velha de Água Fria, Recife-PE", -8.0155, -34.8942, "Dados Abertos Recife / INEP"),
        ("fac-em-dois-unidos", "br-pe-recife-dois-unidos", "school", "municipal", "educacao", Some("sec-educ-recife"), "Escola Municipal Dois Unidos", "Av. Hildebrando de Vasconcelos, Dois Unidos, Recife-PE", -7.9945, -34.9078, "Dados Abertos Recife / INEP"),
        ("fac-cmei-casa-amarela", "br-pe-recife-casa-amarela", "daycare", "municipal", "educacao", Some("sec-educ-recife"), "CMEI Professor Paulo Rosas (Casa Amarela)", "Rua Padre Lemos, Casa Amarela, Recife-PE", -8.0268, -34.9201, "Dados Abertos Recife / INEP"),
        ("fac-em-morro-conceicao", "br-pe-recife-morro-da-conceicao", "school", "municipal", "educacao", Some("sec-educ-recife"), "Escola Municipal Morro da Conceição", "Largo Dom Luiz, Morro da Conceição, Recife-PE", -8.0215, -34.9154, "Dados Abertos Recife / INEP"),
        ("fac-cmei-varzea", "br-pe-recife-varzea", "daycare", "municipal", "educacao", Some("sec-educ-recife"), "CMEI Várzea", "Rua Mário Campelo, Várzea, Recife-PE", -8.0472, -34.9610, "Dados Abertos Recife / INEP"),
        ("fac-em-cordeiro", "br-pe-recife-cordeiro", "school", "municipal", "educacao", Some("sec-educ-recife"), "Escola Municipal Dom Bosco (Cordeiro)", "Av. Caxangá, Cordeiro, Recife-PE", -8.0495, -34.9255, "Dados Abertos Recife / INEP"),
        ("fac-cmei-afogados", "br-pe-recife-afogados", "daycare", "municipal", "educacao", Some("sec-educ-recife"), "CMEI Afogados", "Rua São Miguel, Afogados, Recife-PE", -8.0795, -34.9092, "Dados Abertos Recife / INEP"),
        ("fac-em-jardim-sp", "br-pe-recife-jardim-sao-paulo", "school", "municipal", "educacao", Some("sec-educ-recife"), "Escola Municipal Jardim São Paulo", "Rua Leandro Barreto, Jardim São Paulo, Recife-PE", -8.0842, -34.9412, "Dados Abertos Recife / INEP"),
        ("fac-cmei-ibura", "br-pe-recife-ibura", "daycare", "municipal", "educacao", Some("sec-educ-recife"), "CMEI Ibura de Baixo", "Av. Pernambuco, Ibura, Recife-PE", -8.1265, -34.9382, "Dados Abertos Recife / INEP"),
        ("fac-em-brasilia-teimosa", "br-pe-recife-brasilia-teimosa", "school", "municipal", "educacao", Some("sec-educ-recife"), "Escola Municipal Brasília Teimosa", "Av. Brasília Formosa, Brasília Teimosa, Recife-PE", -8.0838, -34.8785, "Dados Abertos Recife / INEP"),
        // Escolas Estaduais (EREMs)
        ("fac-erem-ginasio-pe", "br-pe-recife-santo-amaro", "school", "state", "educacao", Some("see-pe"), "EREM Ginásio Pernambucano", "Rua da Aurora, Santo Amaro, Recife-PE", -8.0536, -34.8805, "Censo Escolar INEP / SEE-PE"),
        ("fac-erem-beberibe", "br-pe-recife-beberibe", "school", "state", "educacao", Some("see-pe"), "EREM Ageu Magalhães (Beberibe)", "Av. Beberibe, Beberibe, Recife-PE", -8.0068, -34.8962, "Censo Escolar INEP / SEE-PE"),
        ("fac-erem-casa-forte", "br-pe-recife-casa-forte", "school", "state", "educacao", Some("see-pe"), "EREM Silva Jardim (Casa Forte)", "Praça de Casa Forte, Recife-PE", -8.0345, -34.9185, "Censo Escolar INEP / SEE-PE"),
        ("fac-erem-varzea", "br-pe-recife-varzea", "school", "state", "educacao", Some("see-pe"), "EREM Joaquim Xavier de Brito (Várzea)", "Av. Afonso Olindense, Várzea, Recife-PE", -8.0468, -34.9585, "Censo Escolar INEP / SEE-PE"),
        ("fac-erem-san-martin", "br-pe-recife-san-martin", "school", "state", "educacao", Some("see-pe"), "EREM Martins Júnior (San Martin)", "Rua 21 de Abril, San Martin, Recife-PE", -8.0695, -34.9265, "Censo Escolar INEP / SEE-PE"),
        ("fac-erem-boa-viagem", "br-pe-recife-boa-viagem", "school", "state", "educacao", Some("see-pe"), "EREM Santos Dumont (Boa Viagem)", "Av. Domingos Ferreira, Boa Viagem, Recife-PE", -8.1215, -34.8988, "Censo Escolar INEP / SEE-PE"),
        // CRAS e CREAS
        ("fac-cras-rpa1", "br-pe-recife-ilha-joana-bezerra", "cras", "municipal", "assistencia_social", Some("sdsdh-recife"), "CRAS Ilha Joana Bezerra (RPA 1)", "Rua Cabo Eutrópio, Ilha Joana Bezerra, Recife-PE", -8.0715, -34.8935, "Censo SUAS / Dados Abertos Recife"),
        ("fac-creas-rpa1", "br-pe-recife-boa-vista", "creas", "municipal", "assistencia_social", Some("sdsdh-recife"), "CREAS Centro (RPA 1)", "Rua da Soledade, Boa Vista, Recife-PE", -8.0590, -34.8878, "Censo SUAS / Dados Abertos Recife"),
        ("fac-cras-rpa2", "br-pe-recife-campina-do-barreto", "cras", "municipal", "assistencia_social", Some("sdsdh-recife"), "CRAS Campina do Barreto (RPA 2)", "Av. Professor José dos Anjos, Recife-PE", -8.0218, -34.8865, "Censo SUAS / Dados Abertos Recife"),
        ("fac-cras-rpa3", "br-pe-recife-alto-jose-do-pinho", "cras", "municipal", "assistencia_social", Some("sdsdh-recife"), "CRAS Alto José do Pinho (RPA 3)", "Rua Horácio Silva, Alto José do Pinho, Recife-PE", -8.0182, -34.9125, "Censo SUAS / Dados Abertos Recife"),
        ("fac-creas-rpa3", "br-pe-recife-casa-amarela", "creas", "municipal", "assistencia_social", Some("sdsdh-recife"), "CREAS Casa Amarela (RPA 3)", "Rua Padre Lemos, Casa Amarela, Recife-PE", -8.0274, -34.9190, "Censo SUAS / Dados Abertos Recife"),
        ("fac-cras-rpa4", "br-pe-recife-cordeiro", "cras", "municipal", "assistencia_social", Some("sdsdh-recife"), "CRAS Cordeiro (RPA 4)", "Rua Odete Monteiro, Cordeiro, Recife-PE", -8.0512, -34.9290, "Censo SUAS / Dados Abertos Recife"),
        ("fac-cras-rpa5", "br-pe-recife-bongi", "cras", "municipal", "assistencia_social", Some("sdsdh-recife"), "CRAS Bongi (RPA 5)", "Rua Isaac Markman, Bongi, Recife-PE", -8.0678, -34.9185, "Censo SUAS / Dados Abertos Recife"),
        ("fac-creas-rpa5", "br-pe-recife-afogados", "creas", "municipal", "assistencia_social", Some("sdsdh-recife"), "CREAS Afogados (RPA 5)", "Estrada dos Remédios, Afogados, Recife-PE", -8.0770, -34.9080, "Censo SUAS / Dados Abertos Recife"),
        ("fac-cras-rpa6", "br-pe-recife-cohab", "cras", "municipal", "assistencia_social", Some("sdsdh-recife"), "CRAS Cohab / Ibura (RPA 6)", "Av. Chapada do Araripe, Cohab, Recife-PE", -8.1285, -34.9480, "Censo SUAS / Dados Abertos Recife"),
        ("fac-creas-rpa6", "br-pe-recife-pina", "creas", "municipal", "assistencia_social", Some("sdsdh-recife"), "CREAS Pina / Boa Viagem (RPA 6)", "Av. Herculano Bandeira, Pina, Recife-PE", -8.0912, -34.8850, "Censo SUAS / Dados Abertos Recife"),
        // Saúde: UBS, CAPS, UPAs e Hospitais
        ("fac-ubs-santo-amaro", "br-pe-recife-santo-amaro", "ubs", "municipal", "saude", Some("sesau-recife"), "USF Santo Amaro II", "Rua Treze de Maio, Santo Amaro, Recife-PE", -8.0512, -34.8825, "CNES / Dados Abertos Recife"),
        ("fac-capsi-rpa1", "br-pe-recife-boa-vista", "caps", "municipal", "saude", Some("sesau-recife"), "CAPSi Centro (Saúde Mental Infantojuvenil)", "Rua do Hospício, Boa Vista, Recife-PE", -8.0612, -34.8860, "CNES / Dados Abertos Recife"),
        ("fac-ubs-agua-fria", "br-pe-recife-agua-fria", "ubs", "municipal", "saude", Some("sesau-recife"), "Policlínica Amaury Coutinho (RPA 2)", "Rua Iguatu, Campina do Barreto, Recife-PE", -8.0195, -34.8880, "CNES / Dados Abertos Recife"),
        ("fac-ubs-nova-descoberta", "br-pe-recife-nova-descoberta", "ubs", "municipal", "saude", Some("sesau-recife"), "USF Nova Descoberta (RPA 3)", "Av. Nova Descoberta, Recife-PE", -7.9972, -34.9255, "CNES / Dados Abertos Recife"),
        ("fac-capsi-rpa3", "br-pe-recife-tamarineira", "caps", "municipal", "saude", Some("sesau-recife"), "CAPSi Prof. Zaldo Rocha (Tamarineira)", "Estrada do Arraial, Tamarineira, Recife-PE", -8.0278, -34.9062, "CNES / Dados Abertos Recife"),
        ("fac-ubs-varzea", "br-pe-recife-varzea", "ubs", "municipal", "saude", Some("sesau-recife"), "Policlínica Lessa de Andrade (RPA 4)", "Estrada dos Remédios / Madalena, Recife-PE", -8.0545, -34.9185, "CNES / Dados Abertos Recife"),
        ("fac-ubs-afogados", "br-pe-recife-afogados", "ubs", "municipal", "saude", Some("sesau-recife"), "Policlínica Agamenon Magalhães (Afogados)", "Av. Sul, Afogados, Recife-PE", -8.0792, -34.9038, "CNES / Dados Abertos Recife"),
        ("fac-ubs-ibura", "br-pe-recife-ibura", "ubs", "municipal", "saude", Some("sesau-recife"), "Policlínica Arnaldo Marques (Ibura)", "Av. Dois Rios, Ibura, Recife-PE", -8.1225, -34.9360, "CNES / Dados Abertos Recife"),
        ("fac-upa-caxanga", "br-pe-recife-caxanga", "hospital_or_upa", "state", "saude", Some("ses-pe"), "UPA Caxangá (Rede Estadual PE)", "Av. Caxangá, Caxangá, Recife-PE", -8.0365, -34.9565, "CNES / SES-PE"),
        ("fac-upa-imbiribeira", "br-pe-recife-imbiribeira", "hospital_or_upa", "state", "saude", Some("ses-pe"), "UPA Imbiribeira (Rede Estadual PE)", "Av. Mascarenhas de Morais, Imbiribeira, Recife-PE", -8.1112, -34.9135, "CNES / SES-PE"),
        ("fac-hosp-restauracao", "br-pe-recife-derby", "hospital_or_upa", "state", "saude", Some("ses-pe"), "Hospital da Restauração (SES-PE)", "Av. Agamenon Magalhães, Derby, Recife-PE", -8.0542, -34.8992, "CNES / SES-PE"),
        // Cultura e Esporte
        ("fac-teatro-santa-isabel", "br-pe-recife-santo-antonio", "cultural_space", "municipal", "cultura_esporte_lazer", Some("secult-recife"), "Teatro de Santa Isabel", "Praça da República, Santo Antônio, Recife-PE", -8.0608, -34.8780, "Dados Abertos Recife / Mapas Culturais PE"),
        ("fac-compaz-eduardo-campos", "br-pe-recife-alto-santa-terezinha", "cultural_space", "municipal", "cultura_esporte_lazer", Some("secult-recife"), "Compaz Governador Eduardo Campos (Alto Santa Terezinha)", "Av. Aníbal Benévolo, Alto Santa Terezinha, Recife-PE", -8.0085, -34.8915, "Dados Abertos Recife"),
        ("fac-compaz-dom-helder", "br-pe-recife-ilha-joana-bezerra", "cultural_space", "municipal", "cultura_esporte_lazer", Some("secult-recife"), "Compaz Dom Hélder Câmara (Coque / Joana Bezerra)", "Rua Lourenço de Sá, Ilha Joana Bezerra, Recife-PE", -8.0725, -34.8952, "Dados Abertos Recife"),
        ("fac-parque-macaxeira", "br-pe-recife-macaxeira", "sports_space", "municipal", "cultura_esporte_lazer", Some("secult-recife"), "Parque Urbano da Macaxeira (RPA 3)", "Av. Norte Miguel Arraes, Macaxeira, Recife-PE", -8.0112, -34.9310, "Dados Abertos Recife"),
        ("fac-compaz-ariano-suassuna", "br-pe-recife-cordeiro", "cultural_space", "municipal", "cultura_esporte_lazer", Some("secult-recife"), "Compaz Escritor Ariano Suassuna (Cordeiro)", "Av. General San Martin, Cordeiro, Recife-PE", -8.0575, -34.9228, "Dados Abertos Recife"),
        ("fac-compaz-miguel-arraes", "br-pe-recife-caxanga", "sports_space", "municipal", "cultura_esporte_lazer", Some("secult-recife"), "Compaz Governador Miguel Arraes (Caxangá)", "Av. Caxangá, Caxangá, Recife-PE", -8.0342, -34.9535, "Dados Abertos Recife"),
        ("fac-compaz-leda-alves", "br-pe-recife-pina", "cultural_space", "municipal", "cultura_esporte_lazer", Some("secult-recife"), "Compaz Leda Alves (Pina / RPA 6)", "Rua José Rodrigues, Pina, Recife-PE", -8.0935, -34.8872, "Dados Abertos Recife"),
        ("fac-parque-dona-lindu", "br-pe-recife-boa-viagem", "cultural_space", "municipal", "cultura_esporte_lazer", Some("secult-recife"), "Parque Dona Lindu (Boa Viagem)", "Av. Boa Viagem, Boa Viagem, Recife-PE", -8.1415, -34.9042, "Dados Abertos Recife"),
        ("fac-estacao-cultura-afogados", "br-pe-recife-afogados", "cultural_space", "municipal", "cultura_esporte_lazer", Some("secult-recife"), "Centro Cultural Mercado de Afogados (RPA 5)", "Largo da Paz, Afogados, Recife-PE", -8.0778, -34.9052, "Dados Abertos Recife"),
        // OSCs
        ("fac-osc-coque-vive", "br-pe-recife-ilha-joana-bezerra", "osc", "community_nonprofit", "cultura_esporte_lazer", None, "NEIMFA / Rede Coque Vive (OSC)", "Ilha Joana Bezerra, Recife-PE", -8.0718, -34.8942, "Mapa das OSCs (IPEA)"),
        ("fac-osc-bomba-cultural", "br-pe-recife-bomba-do-hemeterio", "osc", "community_nonprofit", "cultura_esporte_lazer", None, "Instituto Cultural Bomba do Hemetério (OSC)", "Bomba do Hemetério, Recife-PE", -8.0185, -34.8990, "Mapa das OSCs (IPEA)"),
        ("fac-osc-casa-amarela-jovem", "br-pe-recife-casa-amarela", "osc", "community_nonprofit", "assistencia_social", None, "Centro Comunitário Casa Amarela Jovem (OSC)", "Casa Amarela, Recife-PE", -8.0245, -34.9175, "Mapa das OSCs (IPEA)"),
        ("fac-osc-varzea-educa", "br-pe-recife-varzea", "osc", "community_nonprofit", "educacao", None, "Instituto Várzea Educa e Protege (OSC)", "Várzea, Recife-PE", -8.0462, -34.9605, "Mapa das OSCs (IPEA)"),
        ("fac-osc-afogados-solidario", "br-pe-recife-afogados", "osc", "community_nonprofit", "assistencia_social", None, "Fórum Popular de Afogados (OSC)", "Afogados, Recife-PE", -8.0785, -34.9072, "Mapa das OSCs (IPEA)"),
        ("fac-osc-ibura-rede", "br-pe-recife-ibura", "osc", "community_nonprofit", "infancia_juventude", None, "Rede de Proteção Comunitária do Ibura (OSC)", "Ibura, Recife-PE", -8.1255, -34.9402, "Mapa das OSCs (IPEA)"),
    ];

    raw.iter()
        .map(|&(id, tid, ft, ms, dom, ma, name, addr, lat, lon, src)| FacilitySeed {
            id,
            territory_id: tid,
            facility_type: ft,
            managing_sphere: ms,
            policy_domain_code: dom,
            managing_authority_id: ma,
            name,
            address: addr,
            lat,
            lon,
            source_name: src,
        })
        .collect()
}

pub struct CommunityOrgSeed {
    pub id: &'static str,
    pub name: &'static str,
    pub territory_id: &'static str,
    pub org_type: &'static str,
    pub verification_status: &'static str,
    pub contact_public: Value,
}

pub fn build_community_orgs() -> Vec<CommunityOrgSeed> {
    vec![
        CommunityOrgSeed { id: "org-rpa1-coque-cidadao", name: "Articulação Comunitária Coque & Centro Cidadão", territory_id: "br-pe-recife-rpa1", org_type: "forum_comunitario", verification_status: "verified", contact_public: json!({"rpa": "RPA 1", "canal": "assembleia mensal"}) },
        CommunityOrgSeed { id: "org-rpa2-norte-vivo", name: "Rede Popular Zona Norte Viva (Água Fria / Beberibe)", territory_id: "br-pe-recife-rpa2", org_type: "associacao_comunitaria", verification_status: "verified", contact_public: json!({"rpa": "RPA 2", "canal": "núcleo comunitário"}) },
        CommunityOrgSeed { id: "org-rpa3-morros-unidos", name: "Fórum dos Morros e Casa Amarela pela Infância", territory_id: "br-pe-recife-rpa3", org_type: "coletivo_infancia", verification_status: "verified", contact_public: json!({"rpa": "RPA 3", "canal": "rede de mães"}) },
        CommunityOrgSeed { id: "org-rpa4-varzea-viva", name: "Associação Comunitária Várzea Viva (RPA 4)", territory_id: "br-pe-recife-rpa4", org_type: "associacao_comunitaria", verification_status: "verified", contact_public: json!({"rpa": "RPA 4", "canal": "comissão de bairro"}) },
        CommunityOrgSeed { id: "org-rpa5-afogados-ativo", name: "Movimento Popular Sudoeste Ativo (Afogados / Mangueira)", territory_id: "br-pe-recife-rpa5", org_type: "associacao_comunitaria", verification_status: "verified", contact_public: json!({"rpa": "RPA 5", "canal": "ouvidoria popular"}) },
        CommunityOrgSeed { id: "org-rpa6-ibura-em-rede", name: "Coletivo Ibura e Brasília Teimosa em Rede (RPA 6)", territory_id: "br-pe-recife-rpa6", org_type: "forum_comunitario", verification_status: "verified", contact_public: json!({"rpa": "RPA 6", "canal": "roda comunitária"}) },
        CommunityOrgSeed { id: "org-rpa4-pendente-demo", name: "Coletivo Novo Cordeiro (em verificação)", territory_id: "br-pe-recife-rpa4", org_type: "coletivo_local", verification_status: "pending", contact_public: json!({"rpa": "RPA 4"}) },
    ]
}
