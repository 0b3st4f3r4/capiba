//! CLI argument parsing into `CommonCliOpts` and a precedence-preserving `Action` enum.

use std::path::PathBuf;

use capiba_etl::EtlOptions;
use capiba_etl::national::orchestrator::DEFAULT_MIN_ACTIVATION_POPULATION;

#[derive(Debug, Clone)]
pub struct CommonCliOpts {
    pub etl: EtlOptions,
    pub explicit_db_path: bool,
    pub postgres_url: Option<String>,
    pub ibge_code: Option<String>,
    pub city_name: Option<String>,
    pub uf: Option<String>,
    pub batch_limit: Option<usize>,
    pub all_municipalities: bool,
    pub years: Vec<i64>,
    pub download_missing: bool,
    pub anatel_fixa_only: bool,
    pub lakehouse_dir: Option<PathBuf>,
    pub trusted_signer_pk_json: Option<PathBuf>,
    pub allow_unsigned_dev_bundle: bool,
    pub skip_100k_online: bool,
    pub signing_seed_arg: Option<String>,
}

impl Default for CommonCliOpts {
    fn default() -> Self {
        Self {
            etl: EtlOptions::default(),
            explicit_db_path: capiba_store::env_file::get_env_var("CAPIBA_DB_PATH").is_some(),
            postgres_url: None,
            ibge_code: None,
            city_name: None,
            uf: None,
            batch_limit: None,
            all_municipalities: false,
            years: Vec::new(),
            download_missing: false,
            anatel_fixa_only: false,
            lakehouse_dir: None,
            trusted_signer_pk_json: None,
            allow_unsigned_dev_bundle: false,
            skip_100k_online: false,
            signing_seed_arg: None,
        }
    }
}

#[derive(Debug, Clone)]
pub enum FiscalAction {
    SyncSiconfiRreo,
    SyncTesouroTransferencias,
    SyncSiconfi,
    SyncAmendments,
    SyncCguSancoes,
    SyncCapag,
    SyncCguEmendas,
    SyncTcePe,
    SyncTceSp,
    SyncTceRs,
    SyncTceCe,
    SyncTcmBa,
    SyncComprasGov,
    SyncPgfnDivida,
    SyncTcuCertidoes,
    SyncTransferegovExtra,
    SyncFalabrOuvidorias,
    SyncFalabrLai,
    SyncQueridoDiario,
    SyncQdGazettes,
    SyncCkanCatalog,
    SyncIpca,
    SyncCauc,
    SyncSadipemPvl,
    LinkContractFacilities,
    SyncPncp,
    SyncTse,
    SyncSenado,
    SyncQsaBulk,
    SyncQsa,
    ImportTseCand(PathBuf),
    ImportTseAccounts(PathBuf),
}

#[derive(Debug, Clone)]
pub enum SocialAction {
    SyncSuas,
    SyncOscs,
    SyncInep,
    SyncSipia,
    SyncCnesBulk,
    SyncCnes,
    SyncAnatel,
    SyncSalic,
    SyncIspRj,
    SyncInfodengue,
    SyncMteListaSuja,
    SyncInepIndicadores,
    SyncSrag,
    SyncInepTeacherManagement,
    SyncFndePnae,
    SyncSenappenSisdepen,
    SyncInssAeat,
    SyncDatasusSihOd,
    SyncOutcomes { all: bool },
    ImportMapasCulturais(PathBuf),
    SyncMapasCulturais,
    ImportInep(PathBuf),
}

#[derive(Debug, Clone)]
pub enum GeoAction {
    SyncLakehouse,
    ExportCorpusBundle(PathBuf),
    ApplyCorpusBundle(PathBuf),
    ActivateAbovePop(f64),
    SyncIbge9514,
    SyncIbgeExtras,
    SyncRegistroCivil,
    SyncFacilityGeo,
    SyncIbgeMunic,
    SyncAtlasS2id,
    SyncSinisa,
    SyncBiomas,
    SyncSnisb,
    SyncAneelDecfec,
    SyncIbgeSidra7b,
    SyncIbgeRegicRiskConsortia,
    SyncIpeaInpe { ipea: bool, inpe: bool },
    SyncSetoresRurais,
    SyncBairrosGeojson,
    SyncBairros,
    SyncCatalog,
    ActivateMunicipality,
    NationalBrazilEtl,
}

#[derive(Debug, Clone)]
pub enum Action {
    Fiscal(FiscalAction),
    Social(SocialAction),
    Geo(GeoAction),
}

impl Action {
    fn precedence(&self) -> u8 {
        match self {
            Self::Geo(GeoAction::SyncLakehouse) => 0,
            Self::Geo(GeoAction::ExportCorpusBundle(_)) => 1,
            Self::Geo(GeoAction::ApplyCorpusBundle(_)) => 2,
            Self::Geo(GeoAction::ActivateAbovePop(_)) => 3,
            Self::Social(SocialAction::SyncSuas) => 4,
            Self::Social(SocialAction::SyncOscs) => 5,
            Self::Social(SocialAction::SyncInep) => 6,
            Self::Social(SocialAction::SyncSipia) => 7,
            Self::Geo(GeoAction::SyncIbge9514) => 8,
            Self::Fiscal(FiscalAction::SyncSiconfiRreo) => 9,
            Self::Fiscal(FiscalAction::SyncTesouroTransferencias) => 10,
            Self::Fiscal(FiscalAction::SyncSiconfi) => 11,
            Self::Social(SocialAction::SyncCnesBulk) => 12,
            Self::Social(SocialAction::SyncCnes) => 13,
            Self::Fiscal(FiscalAction::SyncAmendments) => 14,
            Self::Fiscal(FiscalAction::SyncCguSancoes) => 15,
            Self::Fiscal(FiscalAction::SyncCapag) => 16,
            Self::Geo(GeoAction::SyncIbgeExtras) => 17,
            Self::Fiscal(FiscalAction::SyncCguEmendas) => 18,
            Self::Geo(GeoAction::SyncRegistroCivil) => 19,
            Self::Geo(GeoAction::SyncFacilityGeo) => 20,
            Self::Fiscal(FiscalAction::SyncTcePe) => 21,
            Self::Fiscal(FiscalAction::SyncTceSp) => 22,
            Self::Fiscal(FiscalAction::SyncTceRs) => 23,
            Self::Fiscal(FiscalAction::SyncTceCe) => 24,
            Self::Fiscal(FiscalAction::SyncTcmBa) => 25,
            Self::Fiscal(FiscalAction::SyncComprasGov) => 26,
            Self::Fiscal(FiscalAction::SyncPgfnDivida) => 27,
            Self::Fiscal(FiscalAction::SyncTcuCertidoes) => 28,
            Self::Fiscal(FiscalAction::SyncTransferegovExtra) => 29,
            Self::Social(SocialAction::SyncAnatel) => 30,
            Self::Fiscal(FiscalAction::SyncFalabrOuvidorias) => 31,
            Self::Fiscal(FiscalAction::SyncFalabrLai) => 32,
            Self::Fiscal(FiscalAction::SyncQueridoDiario) => 33,
            Self::Fiscal(FiscalAction::SyncQdGazettes) => 34,
            Self::Geo(GeoAction::SyncIbgeMunic) => 35,
            Self::Geo(GeoAction::SyncAtlasS2id) => 36,
            Self::Geo(GeoAction::SyncSinisa) => 37,
            Self::Social(SocialAction::SyncSalic) => 38,
            Self::Social(SocialAction::SyncIspRj) => 39,
            Self::Fiscal(FiscalAction::SyncCkanCatalog) => 40,
            Self::Fiscal(FiscalAction::SyncIpca) => 41,
            Self::Geo(GeoAction::SyncBiomas) => 42,
            Self::Social(SocialAction::SyncInfodengue) => 43,
            Self::Fiscal(FiscalAction::SyncCauc) => 44,
            Self::Geo(GeoAction::SyncSnisb) => 45,
            Self::Geo(GeoAction::SyncAneelDecfec) => 46,
            Self::Social(SocialAction::SyncMteListaSuja) => 47,
            Self::Social(SocialAction::SyncInepIndicadores) => 48,
            Self::Social(SocialAction::SyncSrag) => 49,
            Self::Fiscal(FiscalAction::SyncSadipemPvl) => 50,
            Self::Geo(GeoAction::SyncIbgeSidra7b) => 51,
            Self::Social(SocialAction::SyncInepTeacherManagement) => 52,
            Self::Geo(GeoAction::SyncIbgeRegicRiskConsortia) => 53,
            Self::Social(SocialAction::SyncFndePnae) => 54,
            Self::Social(SocialAction::SyncSenappenSisdepen) => 55,
            Self::Social(SocialAction::SyncInssAeat) => 56,
            Self::Social(SocialAction::SyncDatasusSihOd) => 57,
            Self::Fiscal(FiscalAction::LinkContractFacilities) => 58,
            Self::Geo(GeoAction::SyncIpeaInpe { .. }) => 59,
            Self::Fiscal(FiscalAction::SyncPncp) => 60,
            Self::Fiscal(FiscalAction::SyncTse) => 61,
            Self::Social(SocialAction::SyncOutcomes { .. }) => 62,
            Self::Social(SocialAction::ImportMapasCulturais(_)) => 63,
            Self::Social(SocialAction::SyncMapasCulturais) => 64,
            Self::Geo(GeoAction::SyncSetoresRurais) => 65,
            Self::Geo(GeoAction::SyncBairrosGeojson) => 66,
            Self::Geo(GeoAction::SyncBairros) => 67,
            Self::Fiscal(FiscalAction::SyncSenado) => 68,
            Self::Fiscal(FiscalAction::SyncQsaBulk) => 69,
            Self::Fiscal(FiscalAction::SyncQsa) => 70,
            Self::Fiscal(FiscalAction::ImportTseCand(_)) => 71,
            Self::Fiscal(FiscalAction::ImportTseAccounts(_)) => 72,
            Self::Social(SocialAction::ImportInep(_)) => 73,
            Self::Geo(GeoAction::SyncCatalog) => 74,
            Self::Geo(GeoAction::ActivateMunicipality) => 75,
            Self::Geo(GeoAction::NationalBrazilEtl) => 76,
        }
    }
}

fn select_action(current: &mut Option<Action>, candidate: Action) {
    match current {
        None => *current = Some(candidate),
        Some(Action::Geo(GeoAction::SyncIpeaInpe { ipea, inpe }))
            if matches!(candidate, Action::Geo(GeoAction::SyncIpeaInpe { .. })) =>
        {
            if let Action::Geo(GeoAction::SyncIpeaInpe {
                ipea: new_ipea,
                inpe: new_inpe,
            }) = candidate
            {
                *ipea |= new_ipea;
                *inpe |= new_inpe;
            }
        }
        Some(Action::Social(SocialAction::SyncOutcomes { all }))
            if matches!(candidate, Action::Social(SocialAction::SyncOutcomes { .. })) =>
        {
            if let Action::Social(SocialAction::SyncOutcomes { all: new_all }) = candidate {
                *all |= new_all;
            }
        }
        Some(existing) if candidate.precedence() < existing.precedence() => {
            *current = Some(candidate);
        }
        _ => {}
    }
}

pub struct ParsedCli {
    pub opts: CommonCliOpts,
    pub action: Action,
}

/// Parses CLI flags into `CommonCliOpts` and the winning `Action`, preserving exact flag precedence.
pub fn parse_cli_args(iter: impl Iterator<Item = String>) -> ParsedCli {
    let mut opts = CommonCliOpts::default();
    let mut selected: Option<Action> = None;
    let mut args = iter.peekable();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--offline" => opts.etl.online = false,
            "--online" => opts.etl.online = true,
            "--skip-100k-online" => opts.skip_100k_online = true,
            "--brasil" | "--brazil" | "--nacional" => {}
            "--sync-catalog" => select_action(&mut selected, Action::Geo(GeoAction::SyncCatalog)),
            "--activate-above-pop" => {
                let next_num = args.peek().and_then(|v| v.parse::<f64>().ok());
                let threshold = if let Some(n) = next_num {
                    let _ = args.next();
                    n
                } else {
                    DEFAULT_MIN_ACTIVATION_POPULATION
                };
                select_action(
                    &mut selected,
                    Action::Geo(GeoAction::ActivateAbovePop(threshold)),
                );
            }
            "--sync-bairros" => select_action(&mut selected, Action::Geo(GeoAction::SyncBairros)),
            "--sync-bairros-geojson" => {
                select_action(&mut selected, Action::Geo(GeoAction::SyncBairrosGeojson));
            }
            "--sync-setores-rurais" => {
                select_action(&mut selected, Action::Geo(GeoAction::SyncSetoresRurais));
            }
            "--sync-mapas-culturais" => {
                select_action(&mut selected, Action::Social(SocialAction::SyncMapasCulturais));
            }
            "--import-mapas-culturais" => {
                if let Some(p) = args.next().map(PathBuf::from) {
                    select_action(
                        &mut selected,
                        Action::Social(SocialAction::ImportMapasCulturais(p)),
                    );
                }
            }
            "--limit" => {
                opts.batch_limit = args.next().and_then(|v| v.trim().parse::<usize>().ok());
            }
            "--sync-senado" => select_action(&mut selected, Action::Fiscal(FiscalAction::SyncSenado)),
            "--sync-qsa" => select_action(&mut selected, Action::Fiscal(FiscalAction::SyncQsa)),
            "--sync-qsa-bulk" => {
                select_action(&mut selected, Action::Fiscal(FiscalAction::SyncQsaBulk));
            }
            "--sync-outcomes" => select_action(
                &mut selected,
                Action::Social(SocialAction::SyncOutcomes { all: false }),
            ),
            "--sync-outcomes-all" => select_action(
                &mut selected,
                Action::Social(SocialAction::SyncOutcomes { all: true }),
            ),
            "--sync-pncp" => select_action(&mut selected, Action::Fiscal(FiscalAction::SyncPncp)),
            "--sync-tse" => select_action(&mut selected, Action::Fiscal(FiscalAction::SyncTse)),
            "--sync-suas" => select_action(&mut selected, Action::Social(SocialAction::SyncSuas)),
            "--sync-oscs" => select_action(&mut selected, Action::Social(SocialAction::SyncOscs)),
            "--sync-inep" => select_action(&mut selected, Action::Social(SocialAction::SyncInep)),
            "--sync-sipia" => select_action(&mut selected, Action::Social(SocialAction::SyncSipia)),
            "--sync-ibge-9514" => {
                select_action(&mut selected, Action::Geo(GeoAction::SyncIbge9514));
            }
            "--sync-siconfi" => {
                select_action(&mut selected, Action::Fiscal(FiscalAction::SyncSiconfi));
            }
            "--sync-siconfi-rreo" => {
                select_action(&mut selected, Action::Fiscal(FiscalAction::SyncSiconfiRreo));
            }
            "--sync-tesouro-transferencias" => select_action(
                &mut selected,
                Action::Fiscal(FiscalAction::SyncTesouroTransferencias),
            ),
            "--sync-cnes" => select_action(&mut selected, Action::Social(SocialAction::SyncCnes)),
            "--sync-cnes-bulk" => {
                select_action(&mut selected, Action::Social(SocialAction::SyncCnesBulk));
            }
            "--sync-amendments" => {
                select_action(&mut selected, Action::Fiscal(FiscalAction::SyncAmendments));
            }
            "--sync-cgu-sancoes" => {
                select_action(&mut selected, Action::Fiscal(FiscalAction::SyncCguSancoes));
            }
            "--sync-capag" => select_action(&mut selected, Action::Fiscal(FiscalAction::SyncCapag)),
            "--sync-ibge-extras" => {
                select_action(&mut selected, Action::Geo(GeoAction::SyncIbgeExtras));
            }
            "--sync-cgu-emendas" => {
                select_action(&mut selected, Action::Fiscal(FiscalAction::SyncCguEmendas));
            }
            "--sync-ipea" => select_action(
                &mut selected,
                Action::Geo(GeoAction::SyncIpeaInpe {
                    ipea: true,
                    inpe: false,
                }),
            ),
            "--sync-inpe" => select_action(
                &mut selected,
                Action::Geo(GeoAction::SyncIpeaInpe {
                    ipea: false,
                    inpe: true,
                }),
            ),
            "--sync-ipea-inpe" => select_action(
                &mut selected,
                Action::Geo(GeoAction::SyncIpeaInpe {
                    ipea: true,
                    inpe: true,
                }),
            ),
            "--sync-registro-civil" => {
                select_action(&mut selected, Action::Geo(GeoAction::SyncRegistroCivil));
            }
            "--sync-facility-geo" => {
                select_action(&mut selected, Action::Geo(GeoAction::SyncFacilityGeo));
            }
            "--download-missing" => opts.download_missing = true,
            "--sync-tce-pe" => select_action(&mut selected, Action::Fiscal(FiscalAction::SyncTcePe)),
            "--sync-tce-sp" => select_action(&mut selected, Action::Fiscal(FiscalAction::SyncTceSp)),
            "--sync-tce-rs" => select_action(&mut selected, Action::Fiscal(FiscalAction::SyncTceRs)),
            "--sync-tce-ce" => select_action(&mut selected, Action::Fiscal(FiscalAction::SyncTceCe)),
            "--sync-tcm-ba" => select_action(&mut selected, Action::Fiscal(FiscalAction::SyncTcmBa)),
            "--sync-compras-gov" => {
                select_action(&mut selected, Action::Fiscal(FiscalAction::SyncComprasGov));
            }
            "--sync-pgfn-divida" => {
                select_action(&mut selected, Action::Fiscal(FiscalAction::SyncPgfnDivida));
            }
            "--sync-tcu-certidoes" => {
                select_action(&mut selected, Action::Fiscal(FiscalAction::SyncTcuCertidoes));
            }
            "--sync-transferegov-extra" => select_action(
                &mut selected,
                Action::Fiscal(FiscalAction::SyncTransferegovExtra),
            ),
            "--all-municipalities" => opts.all_municipalities = true,
            "--sync-anatel" => {
                select_action(&mut selected, Action::Social(SocialAction::SyncAnatel));
            }
            "--anatel-fixa-only" => opts.anatel_fixa_only = true,
            "--sync-falabr-ouvidorias" => select_action(
                &mut selected,
                Action::Fiscal(FiscalAction::SyncFalabrOuvidorias),
            ),
            "--sync-falabr-lai" => {
                select_action(&mut selected, Action::Fiscal(FiscalAction::SyncFalabrLai));
            }
            "--sync-querido-diario" => {
                select_action(&mut selected, Action::Fiscal(FiscalAction::SyncQueridoDiario));
            }
            "--sync-qd-gazettes" => {
                select_action(&mut selected, Action::Fiscal(FiscalAction::SyncQdGazettes));
            }
            "--sync-ibge-munic" => {
                select_action(&mut selected, Action::Geo(GeoAction::SyncIbgeMunic));
            }
            "--sync-atlas-s2id" => {
                select_action(&mut selected, Action::Geo(GeoAction::SyncAtlasS2id));
            }
            "--sync-sinisa" => select_action(&mut selected, Action::Geo(GeoAction::SyncSinisa)),
            "--sync-salic" => select_action(&mut selected, Action::Social(SocialAction::SyncSalic)),
            "--sync-isp-rj" => select_action(&mut selected, Action::Social(SocialAction::SyncIspRj)),
            "--sync-ckan-catalog" => {
                select_action(&mut selected, Action::Fiscal(FiscalAction::SyncCkanCatalog));
            }
            "--sync-ipca" => select_action(&mut selected, Action::Fiscal(FiscalAction::SyncIpca)),
            "--sync-biomas" => select_action(&mut selected, Action::Geo(GeoAction::SyncBiomas)),
            "--sync-infodengue" => {
                select_action(&mut selected, Action::Social(SocialAction::SyncInfodengue));
            }
            "--sync-cauc" => select_action(&mut selected, Action::Fiscal(FiscalAction::SyncCauc)),
            "--sync-snisb" => select_action(&mut selected, Action::Geo(GeoAction::SyncSnisb)),
            "--sync-aneel-decfec" => {
                select_action(&mut selected, Action::Geo(GeoAction::SyncAneelDecfec));
            }
            "--sync-mte-lista-suja" => {
                select_action(&mut selected, Action::Social(SocialAction::SyncMteListaSuja));
            }
            "--sync-inep-indicadores" => select_action(
                &mut selected,
                Action::Social(SocialAction::SyncInepIndicadores),
            ),
            "--sync-srag" => select_action(&mut selected, Action::Social(SocialAction::SyncSrag)),
            "--sync-sadipem-pvl" => {
                select_action(&mut selected, Action::Fiscal(FiscalAction::SyncSadipemPvl));
            }
            "--sync-ibge-sidra-7b" => {
                select_action(&mut selected, Action::Geo(GeoAction::SyncIbgeSidra7b));
            }
            "--sync-inep-teacher-management" => select_action(
                &mut selected,
                Action::Social(SocialAction::SyncInepTeacherManagement),
            ),
            "--sync-ibge-regic-risk-consortia" => select_action(
                &mut selected,
                Action::Geo(GeoAction::SyncIbgeRegicRiskConsortia),
            ),
            "--sync-fnde-pnae" => select_action(
                &mut selected,
                Action::Social(SocialAction::SyncFndePnae),
            ),
            "--sync-senappen-sisdepen" => select_action(
                &mut selected,
                Action::Social(SocialAction::SyncSenappenSisdepen),
            ),
            "--sync-inss-aeat" => select_action(
                &mut selected,
                Action::Social(SocialAction::SyncInssAeat),
            ),
            "--sync-datasus-sih-od" => select_action(
                &mut selected,
                Action::Social(SocialAction::SyncDatasusSihOd),
            ),
            "--link-contract-facilities" => select_action(
                &mut selected,
                Action::Fiscal(FiscalAction::LinkContractFacilities),
            ),
            "--sync-lakehouse" => {
                select_action(&mut selected, Action::Geo(GeoAction::SyncLakehouse));
            }
            "--lakehouse-dir" => opts.lakehouse_dir = args.next().map(PathBuf::from),
            "--years" => {
                if let Some(v) = args.next() {
                    opts.years = v
                        .split(',')
                        .filter_map(|s| s.trim().parse::<i64>().ok())
                        .collect();
                }
            }
            "--import-tse-cand" => {
                if let Some(p) = args.next().map(PathBuf::from) {
                    select_action(&mut selected, Action::Fiscal(FiscalAction::ImportTseCand(p)));
                }
            }
            "--import-tse-accounts" => {
                if let Some(p) = args.next().map(PathBuf::from) {
                    select_action(
                        &mut selected,
                        Action::Fiscal(FiscalAction::ImportTseAccounts(p)),
                    );
                }
            }
            "--import-inep" => {
                if let Some(p) = args.next().map(PathBuf::from) {
                    select_action(&mut selected, Action::Social(SocialAction::ImportInep(p)));
                }
            }
            "--export-corpus-bundle" => {
                if let Some(p) = args.next().map(PathBuf::from) {
                    select_action(
                        &mut selected,
                        Action::Geo(GeoAction::ExportCorpusBundle(p)),
                    );
                }
            }
            "--apply-corpus-bundle" => {
                if let Some(p) = args.next().map(PathBuf::from) {
                    select_action(
                        &mut selected,
                        Action::Geo(GeoAction::ApplyCorpusBundle(p)),
                    );
                }
            }
            "--trusted-signer-pk-json" => {
                opts.trusted_signer_pk_json = args.next().map(PathBuf::from);
            }
            "--allow-unsigned-dev-bundle" => opts.allow_unsigned_dev_bundle = true,
            "--signing-seed" => opts.signing_seed_arg = args.next(),
            "--postgres-url" => opts.postgres_url = args.next(),
            "--db-path" => {
                if let Some(v) = args.next() {
                    opts.etl.db_path = PathBuf::from(v);
                    opts.explicit_db_path = true;
                }
            }
            "--static-dir" => {
                if let Some(v) = args.next() {
                    opts.etl.static_dir = PathBuf::from(v);
                }
            }
            "--ibge" => opts.ibge_code = args.next(),
            "--city" => opts.city_name = args.next(),
            "--uf" => opts.uf = args.next(),
            _ => {}
        }
    }

    let action = match selected {
        Some(a) => a,
        None if opts.ibge_code.is_some() || opts.city_name.is_some() => {
            Action::Geo(GeoAction::ActivateMunicipality)
        }
        None => Action::Geo(GeoAction::NationalBrazilEtl),
    };

    ParsedCli { opts, action }
}

#[cfg(test)]
mod tests {
    use super::{Action, GeoAction, parse_cli_args};

    #[test]
    fn parse_cli_args_tracks_online_and_skip_100k_online() {
        let parsed = parse_cli_args(
            ["--brasil", "--online"]
                .into_iter()
                .map(String::from),
        );
        assert!(matches!(parsed.action, Action::Geo(GeoAction::NationalBrazilEtl)));
        assert!(parsed.opts.etl.online);
        assert!(!parsed.opts.skip_100k_online);

        let parsed_skip = parse_cli_args(
            ["--brasil", "--online", "--skip-100k-online"]
                .into_iter()
                .map(String::from),
        );
        assert!(matches!(parsed_skip.action, Action::Geo(GeoAction::NationalBrazilEtl)));
        assert!(parsed_skip.opts.etl.online);
        assert!(parsed_skip.opts.skip_100k_online);
    }
}
