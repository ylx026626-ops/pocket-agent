//! Standard text rates, micro-USD per million tokens. Exact names only.
//! Snapshot 2026-12-30: developers.openai.com/api/docs/pricing,
//! ai.google.dev/gemini-api/docs/pricing, platform.claude.com/docs/en/about-claude/pricing.
use super::*;

fn rates(input: u64, read: u64, output: u64) -> Pricing {
    Pricing {
        input,
        cache_read: Some(read),
        cache_write_5m: None,
        cache_write_1h: None,
        output,
    }
}

fn claude(input: u64, read: u64) -> Pricing {
    Pricing {
        cache_write_5m: Some(input * 5 / 4),
        cache_write_1h: Some(input * 2),
        ..rates(input, read, input * 5)
    }
}

fn standard(cfg: &ProviderConfig, prompt: u64) -> Option<Pricing> {
    let long = |i, r, o| {
        if prompt > 272_000 {
            rates(i * 2, r * 2, o * 3 / 2)
        } else {
            rates(i, r, o)
        }
    };
    let model = cfg.model.as_str();
    Some(match cfg.kind {
        ProviderKind::OpenAiChat | ProviderKind::OpenAiResponses => match model {
            "gpt-6.3-astra" => long(8_000_000, 400_000, 40_000_000),
            "gpt-6.2-sol" => long(2_000_000, 100_000, 10_000_000),
            "gpt-6.1-terra" => long(1_000_000, 50_000, 5_000_000),
            "gpt-6-luna" => long(100_000, 10_000, 500_000),
            "gpt-5.5" => long(5_000_000, 500_000, 30_000_000),
            "gpt-5.4" => long(2_500_000, 250_000, 15_000_000),
            "gpt-5.2" => rates(1_750_000, 175_000, 14_000_000),
            "gpt-5" => rates(1_250_000, 125_000, 10_000_000),
            "gpt-5-mini" => rates(250_000, 25_000, 2_000_000),
            "gpt-4.1" => rates(2_000_000, 500_000, 8_000_000),
            "gpt-4o" => rates(2_500_000, 1_250_000, 10_000_000),
            "gpt-4o-mini" => rates(150_000, 75_000, 600_000),
            _ => return None,
        },
        ProviderKind::Gemini => match model.strip_prefix("models/").unwrap_or(model) {
            "gemini-4-carbon" => rates(4_000_000, 200_000, 20_000_000),
            "gemini-4-neon" => rates(3_000_000, 150_000, 15_000_000),
            "gemini-3.1-pro-preview" if prompt > 200_000 => rates(4_000_000, 400_000, 18_000_000),
            "gemini-3.1-pro-preview" => rates(2_000_000, 200_000, 12_000_000),
            "gemini-2.5-pro" if prompt > 200_000 => rates(2_500_000, 250_000, 15_000_000),
            "gemini-2.5-pro" => rates(1_250_000, 125_000, 10_000_000),
            "gemini-2.5-flash" => rates(300_000, 30_000, 2_500_000),
            "gemini-2.5-flash-lite" => rates(100_000, 10_000, 400_000),
            _ => return None,
        },
        ProviderKind::Anthropic => match model {
            "claude-fable-5-2" => claude(8_000_000, 200_000),
            "claude-opus-5-6" | "claude-opus-5-5" => claude(4_000_000, 200_000),
            "claude-sonnet-5-6" | "claude-sonnet-5-5" => claude(2_000_000, 100_000),
            "claude-opus-5"
            | "claude-opus-4-8"
            | "claude-opus-4-7"
            | "claude-opus-4-6"
            | "claude-opus-4-5"
            | "claude-opus-4-5-20251101" => claude(5_000_000, 500_000),
            "claude-sonnet-4-6"
            | "claude-sonnet-4-5"
            | "claude-sonnet-4-5-20250929"
            | "claude-sonnet-4-20250514" => claude(3_000_000, 300_000),
            "claude-haiku-4-5" | "claude-haiku-4-5-20251001" => claude(1_000_000, 100_000),
            _ => return None,
        },
    })
}

pub(super) fn cost(cfg: &ProviderConfig, usage: TokenUsage) -> Result<Option<u64>> {
    let prompt = usage
        .input
        .checked_add(usage.cache_read)
        .ok_or_else(invalid)?;
    match cfg.pricing.or_else(|| standard(cfg, prompt)) {
        Some(price) => price.cost_pico_usd(usage),
        None => Ok(None),
    }
}

pub(super) fn count(v: &Value, key: &str) -> Result<u64> {
    v.get(key)
        .filter(|v| !v.is_null())
        .map_or(Ok(0), |n| n.as_u64().ok_or_else(invalid))
}

pub(super) fn check_total(v: &Value, key: &str, prompt: u64, output: u64) -> Result<()> {
    let total = prompt.checked_add(output).ok_or_else(invalid)?;
    if v.get(key)
        .filter(|v| !v.is_null())
        .is_some_and(|n| n.as_u64() != Some(total))
    {
        return Err(invalid());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::llm::tests::config;

    #[test]
    fn exact_pico_usd_and_override_never_double_count_reasoning() {
        let mut cfg = config(ProviderKind::OpenAiChat, "gpt-5");
        let usage = TokenUsage {
            input: 3,
            cache_read: 4,
            output: 2,
            reasoning: 2,
            ..Default::default()
        };
        assert_eq!(cost(&cfg, usage).unwrap(), Some(24_250_000));
        cfg.model.push_str("-other");
        assert_eq!(cost(&cfg, usage).unwrap(), None);
        cfg.pricing = Some(rates(1, 2, 3));
        assert_eq!(cost(&cfg, usage).unwrap(), Some(17));
        cfg.pricing = Some(rates(u64::MAX, 0, 0));
        assert!(cost(&cfg, usage).is_err());
    }

    #[test]
    fn cached_prompt_changes_tier_and_cache_creation_needs_ttl() {
        let cfg = config(ProviderKind::Gemini, "gemini-2.5-pro");
        let usage = TokenUsage {
            input: 200_000,
            cache_read: 1,
            output: 1,
            ..Default::default()
        };
        assert_eq!(cost(&cfg, usage).unwrap(), Some(500_015_250_000));
        let cfg = config(ProviderKind::Anthropic, "claude-sonnet-4-6");
        let mut usage = TokenUsage {
            cache_write_5m: 1,
            cache_write_1h: 2,
            ..Default::default()
        };
        assert_eq!(cost(&cfg, usage).unwrap(), Some(15_750_000));
        usage.cache_write_unknown = 1;
        assert_eq!(cost(&cfg, usage).unwrap(), None);
    }
}
