use std::{convert::TryFrom, io};

use anyhow::{Result, anyhow};
use ferricel_core::{ModuleInfo, inspect as ferricel_inspect};
use is_terminal::IsTerminal;
use policy_evaluator::{
    constants::*,
    policy_evaluator::PolicyExecutionMode,
    policy_fetcher::{
        oci_client::manifest::OciDescriptor, registry::Registry, sources::Sources, store::Store,
    },
    policy_metadata::Metadata,
};
use prettytable::{Table, format::FormatBuilder, row};
use termimad::{FmtText, MadSkin, terminal_size};

pub(crate) async fn inspect(
    uri_or_sha_prefix: &str,
    output: OutputType,
    sources: Option<Sources>,
    no_color: bool,
    no_signatures: bool,
    store: &Store,
) -> Result<()> {
    let uri = crate::utils::map_path_to_uri(uri_or_sha_prefix, store)?;
    let wasm_path = crate::utils::wasm_path(&uri, store)?;
    let metadata_printer = MetadataPrinter::from(&output);

    let metadata = Metadata::from_path(&wasm_path)
        .map_err(|e| anyhow!("Error parsing policy metadata: {}", e))?;

    match metadata {
        Some(metadata) => {
            metadata_printer.print(&metadata, no_color)?;

            if metadata.execution_mode == PolicyExecutionMode::Ferricel {
                let wasm =
                    std::fs::read(&wasm_path).map_err(|e| anyhow!("cannot read wasm file: {e}"))?;
                let module_info = ferricel_inspect(&wasm)
                    .map_err(|e| anyhow!("cannot inspect ferricel module: {e}"))?;
                println!();
                FerricelPrinter::from(&output).print(&module_info, no_color)?;
            }
        }
        None => {
            return Err(anyhow!(
                "No Kubewarden metadata found inside of '{}'.\nPolicies can be annotated with the `kwctl annotate` command.",
                uri
            ));
        }
    };

    if no_signatures || !uri.starts_with("registry://") {
        return Ok(());
    }

    match Registry::new()
        .discover_cosign_signatures(&uri, sources.as_ref())
        .await
    {
        Ok(signatures) => {
            let layers = signatures.bundles.iter().map(|candidate| &candidate.layer);
            print!("{}", render_discovered_signatures(&output, layers)?);
        }
        Err(error) => eprintln!("Cannot list Sigstore signatures for {uri}: {error}"),
    }

    Ok(())
}

pub(crate) enum OutputType {
    Yaml,
    Pretty,
}

impl TryFrom<Option<&str>> for OutputType {
    type Error = anyhow::Error;

    fn try_from(value: Option<&str>) -> Result<Self, Self::Error> {
        match value {
            Some("yaml") => Ok(Self::Yaml),
            None => Ok(Self::Pretty),
            Some(unknown) => Err(anyhow!("Invalid output format '{}'", unknown)),
        }
    }
}

enum MetadataPrinter {
    Yaml,
    Pretty,
}

impl From<&OutputType> for MetadataPrinter {
    fn from(output_type: &OutputType) -> Self {
        match output_type {
            OutputType::Yaml => Self::Yaml,
            OutputType::Pretty => Self::Pretty,
        }
    }
}

impl MetadataPrinter {
    fn print(&self, metadata: &Metadata, no_color: bool) -> Result<()> {
        match self {
            MetadataPrinter::Yaml => {
                let metadata_yaml = serde_yaml::to_string(metadata)?;
                print!("{metadata_yaml}");
                Ok(())
            }
            MetadataPrinter::Pretty => {
                self.print_metadata_generic_info(metadata)?;
                println!();
                self.print_metadata_rules(metadata, no_color)?;
                println!();
                if !metadata.context_aware_resources.is_empty() {
                    self.print_metadata_context_aware_resources(metadata, no_color)?;
                    println!();
                }
                self.print_metadata_usage(metadata, no_color);
                Ok(())
            }
        }
    }

    fn annotation_to_row_key(&self, text: &str) -> String {
        format!("{}:", text.trim_prefix("io.kubewarden.policy."))
    }

    fn print_metadata_generic_info(&self, metadata: &Metadata) -> Result<()> {
        let protocol_version = metadata
            .protocol_version
            .clone()
            .ok_or_else(|| anyhow!("Invalid policy: protocol_version not defined"))?;

        let pretty_annotations = [
            KUBEWARDEN_ANNOTATION_POLICY_TITLE,
            KUBEWARDEN_ANNOTATION_POLICY_DESCRIPTION,
            KUBEWARDEN_ANNOTATION_POLICY_AUTHOR,
            KUBEWARDEN_ANNOTATION_POLICY_URL,
            KUBEWARDEN_ANNOTATION_POLICY_SOURCE,
            KUBEWARDEN_ANNOTATION_POLICY_LICENSE,
        ];
        let mut annotations = metadata.annotations.clone().unwrap_or_default();

        let mut table = Table::new();
        table.set_format(FormatBuilder::new().padding(0, 1).build());

        table.add_row(row![Fmbl -> "Details"]);
        for annotation in pretty_annotations.iter() {
            if let Some(value) = annotations.get(&String::from(*annotation)) {
                table.add_row(row![Fgbl -> self.annotation_to_row_key(annotation), d -> value]);
                annotations.remove(&String::from(*annotation));
            }
        }
        table.add_row(row![Fgbl -> "mutating:", metadata.mutating]);
        table.add_row(row![Fgbl -> "background audit support:", metadata.background_audit]);
        table.add_row(row![Fgbl -> "context aware:", !metadata.context_aware_resources.is_empty()]);
        table.add_row(row![Fgbl -> "policy type:", metadata.policy_type]);
        table.add_row(row![Fgbl -> "execution mode:", metadata.execution_mode]);
        if metadata.execution_mode == PolicyExecutionMode::KubewardenWapc {
            table.add_row(row![Fgbl -> "protocol version:", protocol_version]);
        }
        if let Some(minimum_kubewarden_version) = &metadata.minimum_kubewarden_version {
            table.add_row(row![Fgbl -> "minimum kubewarden version:", minimum_kubewarden_version]);
        }

        let _usage = annotations.remove(KUBEWARDEN_ANNOTATION_POLICY_USAGE);
        if !annotations.is_empty() {
            table.add_row(row![]);
            table.add_row(row![Fmbl -> "Annotations"]);
            for (annotation, value) in annotations.iter() {
                table.add_row(row![Fgbl -> annotation, d -> value]);
            }
        }
        table.printstd();
        Ok(())
    }

    fn print_metadata_rules(&self, metadata: &Metadata, no_color: bool) -> Result<()> {
        let rules_yaml = serde_yaml::to_string(&metadata.rules)?;

        // Quick hack to print a colorized "Rules" section, with the same
        // style as the other sections we print
        let mut table = Table::new();
        table.set_format(FormatBuilder::new().padding(0, 1).build());
        table.add_row(row![Fmbl -> "Rules"]);
        table.printstd();

        let text = format!("```yaml\n{rules_yaml}```");
        self.render_markdown(&text, no_color);
        Ok(())
    }

    fn print_metadata_context_aware_resources(
        &self,
        metadata: &Metadata,
        no_color: bool,
    ) -> Result<()> {
        let resources_yaml = serde_yaml::to_string(&metadata.context_aware_resources)?;

        // Quick hack to print a colorized "Context Aware" section, with the same
        // style as the other sections we print
        let mut table = Table::new();
        table.set_format(FormatBuilder::new().padding(0, 1).build());
        table.add_row(row![Fmbl -> "Context Aware"]);
        table.printstd();

        println!(
            "The policy requires access to the following Kubernetes resources at evaluation time:"
        );

        let text = format!("```yaml\n{resources_yaml}```");
        self.render_markdown(&text, no_color);
        println!("To avoid abuses, review carefully what the policy requires access to.");

        Ok(())
    }

    fn print_metadata_usage(&self, metadata: &Metadata, no_color: bool) {
        let usage = match metadata.annotations.clone() {
            None => None,
            Some(annotations) => annotations
                .get(KUBEWARDEN_ANNOTATION_POLICY_USAGE)
                .map(String::from),
        };

        if usage.is_none() {
            return;
        }

        // Quick hack to print a colorized "Rules" section, with the same
        // style as the other sections we print
        let mut table = Table::new();
        table.set_format(FormatBuilder::new().padding(0, 1).build());
        table.add_row(row![Fmbl -> "Usage"]);
        table.printstd();

        let fenced_usage = format!("---\n{}\n---", usage.unwrap());
        self.render_markdown(&fenced_usage, no_color);
    }

    fn render_markdown(&self, text: &str, no_color: bool) {
        let mut skin: MadSkin = if no_color || !io::stdout().is_terminal() {
            MadSkin::no_style()
        } else {
            MadSkin::default()
        };
        skin.headers[0].align = termimad::Alignment::Left;

        let (mut width, _) = terminal_size();
        if width > 120 {
            // limit width to print nicer rulers
            width = 120;
        }
        let fmt_text = FmtText::from_text(&skin, text.into(), Some(width as usize));
        print!("{}", fmt_text);
    }
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct DiscoveredBundle<'a> {
    digest: &'a str,
    media_type: &'a str,
    size: i64,
}

#[derive(serde::Serialize)]
struct DiscoveredSignaturesReport<'a> {
    signatures: Vec<DiscoveredBundle<'a>>,
}

fn render_discovered_signatures<'a>(
    output: &OutputType,
    layers: impl Iterator<Item = &'a OciDescriptor>,
) -> Result<String> {
    let mut layers = layers.peekable();
    match output {
        OutputType::Yaml => {
            let signatures = layers
                .map(|layer| DiscoveredBundle {
                    digest: &layer.digest,
                    media_type: &layer.media_type,
                    size: layer.size,
                })
                .collect();
            Ok(serde_yaml::to_string(&DiscoveredSignaturesReport {
                signatures,
            })?)
        }
        OutputType::Pretty if layers.peek().is_none() => {
            Ok("\nNo supported Sigstore signatures found\n".to_owned())
        }
        OutputType::Pretty => {
            let mut output = "\nSigstore signatures (not verified)\n\n".to_owned();
            for layer in layers {
                let mut table = Table::new();
                table.set_format(FormatBuilder::new().padding(0, 1).build());
                table.add_row(row!["Digest: ", layer.digest]);
                table.add_row(row!["Media type: ", layer.media_type]);
                table.add_row(row!["Size: ", layer.size]);
                output.push_str(&table.to_string());
            }
            Ok(output)
        }
    }
}

enum FerricelPrinter {
    Yaml,
    Pretty,
}

impl From<&OutputType> for FerricelPrinter {
    fn from(output_type: &OutputType) -> Self {
        match output_type {
            OutputType::Yaml => Self::Yaml,
            OutputType::Pretty => Self::Pretty,
        }
    }
}

impl FerricelPrinter {
    fn print(&self, info: &ModuleInfo, no_color: bool) -> Result<()> {
        match self {
            FerricelPrinter::Yaml => self.print_yaml(info),
            FerricelPrinter::Pretty => self.print_pretty(info, no_color),
        }
    }

    fn print_yaml(&self, info: &ModuleInfo) -> Result<()> {
        // Emit a merge-friendly mapping so the full inspect -o yaml output
        // remains a single parseable YAML document.
        #[derive(serde::Serialize)]
        #[serde(rename_all = "camelCase")]
        struct FerricelYaml<'a> {
            producers: &'a [ferricel_core::ProducerField],
            #[serde(skip_serializing_if = "Option::is_none")]
            vap_source: Option<&'a str>,
            #[serde(skip_serializing_if = "<[String]>::is_empty")]
            vap_variables: &'a [String],
        }
        let doc = FerricelYaml {
            producers: &info.producers,
            vap_source: info.vap_source.as_deref(),
            vap_variables: &info.vap_variables,
        };
        print!("{}", serde_yaml::to_string(&doc)?);
        Ok(())
    }

    fn print_pretty(&self, info: &ModuleInfo, no_color: bool) -> Result<()> {
        // Section header — same magenta style as Rules / Context Aware.
        let mut table = Table::new();
        table.set_format(FormatBuilder::new().padding(0, 1).build());
        table.add_row(row![Fmbl -> "Ferricel"]);
        table.printstd();

        // Producers — one line per field.
        if !info.producers.is_empty() {
            for field in &info.producers {
                let values: Vec<String> = field
                    .values
                    .iter()
                    .map(|v| {
                        if v.version.is_empty() {
                            v.name.clone()
                        } else {
                            format!("{} {}", v.name, v.version)
                        }
                    })
                    .collect();
                let mut row_table = Table::new();
                row_table.set_format(FormatBuilder::new().padding(0, 1).build());
                row_table.add_row(row![Fgbl -> format!("{}:", field.name), d -> values.join(", ")]);
                row_table.printstd();
            }
        }

        // VAP variables referenced — one comma-separated line, same style
        // as the Producers rows above.
        if !info.vap_variables.is_empty() {
            let mut row_table = Table::new();
            row_table.set_format(FormatBuilder::new().padding(0, 1).build());
            row_table.add_row(
                row![Fgbl -> "VAP variables (referenced):", d -> info.vap_variables.join(", ")],
            );
            row_table.printstd();
        }

        // VAP source — fenced YAML block via the markdown renderer.
        if let Some(src) = &info.vap_source {
            println!();
            let mut header_table = Table::new();
            header_table.set_format(FormatBuilder::new().padding(0, 1).build());
            header_table.add_row(row![Fgbl -> "source:"]);
            header_table.printstd();

            let text = format!("```yaml\n{src}```");
            Self::render_markdown(&text, no_color);
        }

        Ok(())
    }

    fn render_markdown(text: &str, no_color: bool) {
        let mut skin: MadSkin = if no_color || !io::stdout().is_terminal() {
            MadSkin::no_style()
        } else {
            MadSkin::default()
        };
        skin.headers[0].align = termimad::Alignment::Left;

        let (mut width, _) = terminal_size();
        if width > 120 {
            width = 120;
        }
        let fmt_text = FmtText::from_text(&skin, text.into(), Some(width as usize));
        print!("{}", fmt_text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovered_signatures_are_unverified_layer_details() {
        let layer = OciDescriptor {
            digest: "sha256:test".to_owned(),
            media_type: "application/vnd.dev.sigstore.bundle.v0.3+json".to_owned(),
            size: 123,
            annotations: Some([("identity".to_owned(), "unverified claim".to_owned())].into()),
            ..Default::default()
        };
        let pretty = render_discovered_signatures(&OutputType::Pretty, [&layer].into_iter())
            .expect("render signature details");
        assert!(pretty.contains("Sigstore signatures (not verified)"));
        assert!(pretty.contains(&layer.digest));
        assert!(!pretty.contains("unverified claim"));

        let yaml = render_discovered_signatures(&OutputType::Yaml, [&layer].into_iter())
            .expect("render signature details as YAML");
        let report: serde_yaml::Value = serde_yaml::from_str(&yaml).expect("valid YAML report");
        assert_eq!(
            report["signatures"][0]["digest"].as_str(),
            Some(layer.digest.as_str())
        );
        assert_eq!(report["signatures"][0]["size"].as_i64(), Some(layer.size));
        assert!(!yaml.contains("unverified claim"));
    }

    #[test]
    fn empty_discovery_is_reported() {
        let pretty = render_discovered_signatures(&OutputType::Pretty, std::iter::empty())
            .expect("render empty discovery result");
        assert!(pretty.contains("No supported Sigstore signatures found"));
        let yaml = render_discovered_signatures(&OutputType::Yaml, std::iter::empty())
            .expect("render empty discovery result as YAML");
        let report: serde_yaml::Value = serde_yaml::from_str(&yaml).expect("valid YAML report");
        assert_eq!(report["signatures"].as_sequence().map(Vec::len), Some(0));
    }
}
