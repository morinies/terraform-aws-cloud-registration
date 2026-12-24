# Opt-in real-time read-only CloudTrail events (ingest_readonly_events).
# A parallel rule next to the rw and ro rules in rules.tf. Those rules do not change.

locals {
  # The pattern file is the checked source that the CloudFormation templates also use (configs
  # modular-cft/rt_readonly_pattern.json): a list with one event pattern per rule. The split follows the
  # read-only rule group of configs PR #2355 (pattern size limit). jsondecode/jsonencode removes the whitespace.
  rt_ro_patterns = [for p in jsondecode(file("${path.module}/rt_readonly_pattern.json")) : jsonencode(p)]
  # Rule 1 keeps the name cs-rt-ro-cloudtrail (and index 0), so existing state stays valid. The cs-rt-* names
  # are trusted by the CSPMEventBridge role, so rules can be added later without an IAM change.
  rt_ro_rule_names = [for i in range(length(local.rt_ro_patterns)) :
    "${var.resource_prefix}cs-rt-ro-cloudtrail${i == 0 ? "" : "-${i + 1}"}${var.resource_suffix}"
  ]

  # Gov-commercial is out of scope: its primary region has no EventBridge role ARN.
  rt_ro_enabled         = var.ingest_readonly_events && local.use_eventbridge_method && !var.is_gov_commercial
  rt_ro_webhook_enabled = local.rt_ro_enabled && var.readonly_delivery_method == "webhook"
  create_rt_ro          = local.rt_ro_enabled && var.create_rules
  create_rt_ro_webhook  = local.create_rt_ro && var.readonly_delivery_method == "webhook"
}

resource "aws_cloudwatch_event_connection" "rt_ro" {
  count              = local.create_rt_ro_webhook ? 1 : 0
  name               = "${var.resource_prefix}cs-rt-connection${var.resource_suffix}"
  authorization_type = "API_KEY"
  auth_parameters {
    api_key {
      key   = "x-cs-ingest-key"
      value = var.readonly_ingest_token
    }
  }

  lifecycle {
    precondition {
      condition     = var.readonly_ingest_token != ""
      error_message = "readonly_ingest_token is required when readonly_delivery_method is webhook."
    }
  }
}

resource "aws_cloudwatch_event_api_destination" "rt_ro" {
  count                            = local.create_rt_ro_webhook ? 1 : 0
  name                             = "${var.resource_prefix}cs-rt-ingest${var.resource_suffix}"
  connection_arn                   = aws_cloudwatch_event_connection.rt_ro[0].arn
  invocation_endpoint              = var.readonly_ingest_endpoint
  http_method                      = "POST"
  invocation_rate_limit_per_second = 300 # AWS default. Examine again after the peak-rate study.

  lifecycle {
    # A precondition and not a cross-variable validation: that needs Terraform >= 1.9.
    precondition {
      condition     = var.readonly_ingest_endpoint != "" && var.readonly_ingest_token != "" && var.falcon_cid != ""
      error_message = "readonly_ingest_endpoint, readonly_ingest_token and falcon_cid are required when readonly_delivery_method is webhook."
    }
  }
}

resource "aws_cloudwatch_event_rule" "rt_ro" {
  count         = local.create_rt_ro ? length(local.rt_ro_patterns) : 0
  name          = local.rt_ro_rule_names[count.index]
  description   = "cs-rt-ro v1 CrowdStrike real-time read-only events" # v1 is the content version that the health check reads.
  event_pattern = local.rt_ro_patterns[count.index]
  state         = "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS"
  tags          = var.tags
}

resource "aws_cloudwatch_event_target" "rt_ro_bus" {
  count     = local.create_rt_ro && !local.create_rt_ro_webhook ? length(aws_cloudwatch_event_rule.rt_ro) : 0
  rule      = aws_cloudwatch_event_rule.rt_ro[count.index].name
  arn       = local.eventbus_arn
  role_arn  = local.eventbridge_role_arn
  target_id = "CrowdStrikeRTBus"
  # No retry_policy: EventBridge rejects it for event bus targets (as the existing rw/ro targets).

  depends_on = [
    aws_iam_role_policy.inline_policy,
  ]
}

resource "aws_cloudwatch_event_target" "rt_ro_webhook" {
  count     = local.create_rt_ro_webhook ? length(aws_cloudwatch_event_rule.rt_ro) : 0
  rule      = aws_cloudwatch_event_rule.rt_ro[count.index].name
  arn       = aws_cloudwatch_event_api_destination.rt_ro[0].arn
  role_arn  = local.eventbridge_role_arn
  target_id = "CrowdStrikeRTWebhook"
  http_target {
    header_parameters = {
      "x-cs-cid"     = var.falcon_cid
      "x-cs-account" = local.account_id
    }
  }
  retry_policy {
    maximum_event_age_in_seconds = 86400
    maximum_retry_attempts       = 185
  }

  depends_on = [
    aws_iam_role_policy.invoke_api_destination,
  ]
}

# The EventBridge role is global, so only the primary region adds this policy.
# It does not follow create_rules: other regions can use the webhook when the primary region has no rules.
resource "aws_iam_role_policy" "invoke_api_destination" {
  count = local.rt_ro_webhook_enabled && var.is_primary_region ? 1 : 0
  name  = "eventbridge-invoke-api-destination"
  role  = aws_iam_role.eventbridge[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "events:InvokeApiDestination"
      Resource = "arn:${local.aws_partition}:events:*:${local.account_id}:api-destination/${var.resource_prefix}cs-rt-*"
    }]
  })
}
