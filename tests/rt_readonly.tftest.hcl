# Tests for the opt-in real-time read-only CloudTrail rule (ingest_readonly_events).
# Mock providers only: no AWS or CrowdStrike API calls. Needs Terraform >= 1.7.

mock_provider "aws" {
  mock_data "aws_partition" {
    defaults = {
      partition = "aws"
    }
  }
  # The root run reads these. They must agree with the region and account checks in main.tf.
  mock_data "aws_region" {
    defaults = {
      id   = "us-east-1"
      name = "us-east-1"
    }
  }
  mock_data "aws_caller_identity" {
    defaults = {
      account_id = "123456789012"
    }
  }
  mock_data "aws_iam_policy_document" {
    defaults = {
      json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}"
    }
  }
  # The provider validates these as ARNs, so random mock strings do not work.
  mock_resource "aws_cloudwatch_event_connection" {
    defaults = {
      arn = "arn:aws:events:us-east-1:123456789012:connection/pre-cs-rt-connection-suf/00000000-0000-0000-0000-000000000000"
    }
  }
  mock_resource "aws_cloudwatch_event_api_destination" {
    defaults = {
      arn = "arn:aws:events:us-east-1:123456789012:api-destination/pre-cs-rt-ingest-suf/00000000-0000-0000-0000-000000000000"
    }
  }
}

mock_provider "crowdstrike" {}

variables {
  account_id           = "123456789012"
  region               = "us-east-1"
  primary_region       = "us-east-1"
  is_primary_region    = true
  eventbus_arn         = "arn:aws:events:us-east-1:111111111111:event-bus/cs-bus"
  falcon_client_id     = "id"
  falcon_client_secret = "secret"
  resource_prefix      = "pre-"
  resource_suffix      = "-suf"
}

run "default_creates_nothing" {
  command = plan

  module {
    source = "./modules/realtime-visibility"
  }

  assert {
    condition     = length(aws_cloudwatch_event_rule.rt_ro) == 0
    error_message = "rt_ro rule must not exist when ingest_readonly_events is false"
  }
  assert {
    condition     = length(aws_cloudwatch_event_connection.rt_ro) == 0 && length(aws_cloudwatch_event_api_destination.rt_ro) == 0
    error_message = "webhook resources must not exist when ingest_readonly_events is false"
  }
  assert {
    condition     = length(aws_cloudwatch_event_target.rt_ro_bus) == 0 && length(aws_cloudwatch_event_target.rt_ro_webhook) == 0
    error_message = "rt_ro targets must not exist when ingest_readonly_events is false"
  }
}

run "bus_delivery" {
  command = plan

  module {
    source = "./modules/realtime-visibility"
  }

  variables {
    ingest_readonly_events   = true
    readonly_delivery_method = "bus"
    create_rules             = true
  }

  assert {
    condition     = length(aws_cloudwatch_event_rule.rt_ro) == 4
    error_message = "expected the rule group of 4 rt_ro rules (one per pattern in rt_readonly_pattern.json)"
  }
  assert {
    condition = [for r in aws_cloudwatch_event_rule.rt_ro : r.name] == [
      "pre-cs-rt-ro-cloudtrail-suf", "pre-cs-rt-ro-cloudtrail-2-suf", "pre-cs-rt-ro-cloudtrail-3-suf", "pre-cs-rt-ro-cloudtrail-4-suf",
    ]
    error_message = "rule names must be <prefix>cs-rt-ro-cloudtrail[-2..-4]<suffix>; rule 1 keeps the old name so existing state stays valid"
  }
  assert {
    condition     = alltrue([for r in aws_cloudwatch_event_rule.rt_ro : r.state == "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS"])
    error_message = "every rule state must be ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS"
  }
  assert {
    condition     = alltrue([for r in aws_cloudwatch_event_rule.rt_ro : startswith(r.description, "cs-rt-ro v1 ")])
    error_message = "every rule description must start with the content version 'cs-rt-ro v1 '"
  }
  assert {
    condition     = [for r in aws_cloudwatch_event_rule.rt_ro : r.event_pattern] == [for p in jsondecode(file("./modules/realtime-visibility/rt_readonly_pattern.json")) : jsonencode(p)]
    error_message = "rule N event_pattern must be pattern N of rt_readonly_pattern.json"
  }
  assert {
    condition     = alltrue([for r in aws_cloudwatch_event_rule.rt_ro : length(r.event_pattern) < 1900])
    error_message = "every minified pattern must be < 1900 characters (EventBridge limit 2048)"
  }
  assert {
    condition     = length(aws_cloudwatch_event_target.rt_ro_bus) == 4 && length(aws_cloudwatch_event_target.rt_ro_webhook) == 0
    error_message = "expected 1 bus target per rule and 0 webhook targets"
  }
  assert {
    condition     = [for t in aws_cloudwatch_event_target.rt_ro_bus : t.rule] == [for r in aws_cloudwatch_event_rule.rt_ro : r.name]
    error_message = "bus target N must be on rule N"
  }
  assert {
    condition     = alltrue([for t in aws_cloudwatch_event_target.rt_ro_bus : t.arn == var.eventbus_arn])
    error_message = "every bus target arn must be the CrowdStrike event bus"
  }
  assert {
    condition     = alltrue([for t in aws_cloudwatch_event_target.rt_ro_bus : t.role_arn == "arn:aws:iam::123456789012:role/pre-CrowdStrikeCSPMEventBridge-suf"])
    error_message = "every bus target must use the EventBridge role"
  }
  assert {
    # EventBridge rejects a retry policy on an event bus target (PutTargets ValidationException).
    condition     = alltrue([for t in aws_cloudwatch_event_target.rt_ro_bus : length(t.retry_policy) == 0])
    error_message = "bus target must not set a retry policy: EventBridge rejects it for event bus targets"
  }
  assert {
    condition     = length(aws_cloudwatch_event_connection.rt_ro) == 0 && length(aws_cloudwatch_event_api_destination.rt_ro) == 0
    error_message = "bus delivery must not create webhook resources"
  }
  assert {
    condition     = length(aws_iam_role_policy.invoke_api_destination) == 0
    error_message = "bus delivery must not create the invoke policy"
  }
}

run "create_rules_false_creates_nothing" {
  command = plan

  module {
    source = "./modules/realtime-visibility"
  }

  variables {
    ingest_readonly_events = true
    create_rules           = false
  }

  assert {
    condition     = length(aws_cloudwatch_event_rule.rt_ro) == 0
    error_message = "rt_ro rule must follow create_rules"
  }
}

run "webhook_delivery" {
  # apply on mocks: the API destination ARN is only known after apply.
  command = apply

  module {
    source = "./modules/realtime-visibility"
  }

  variables {
    ingest_readonly_events   = true
    readonly_delivery_method = "webhook"
    readonly_ingest_endpoint = "https://ingest.example.com/v1/aws/cloudtrail"
    readonly_ingest_token    = "v1.token"
    falcon_cid               = "0123456789abcdef0123456789abcdef"
  }

  assert {
    condition     = length(aws_cloudwatch_event_connection.rt_ro) == 1
    error_message = "expected 1 connection"
  }
  assert {
    condition     = aws_cloudwatch_event_connection.rt_ro[0].name == "pre-cs-rt-connection-suf"
    error_message = "connection name must be <prefix>cs-rt-connection<suffix>"
  }
  assert {
    condition     = aws_cloudwatch_event_connection.rt_ro[0].authorization_type == "API_KEY" && aws_cloudwatch_event_connection.rt_ro[0].auth_parameters[0].api_key[0].key == "x-cs-ingest-key"
    error_message = "connection must use API_KEY with header x-cs-ingest-key"
  }
  assert {
    condition     = length(aws_cloudwatch_event_api_destination.rt_ro) == 1
    error_message = "expected 1 API destination"
  }
  assert {
    condition     = aws_cloudwatch_event_api_destination.rt_ro[0].name == "pre-cs-rt-ingest-suf"
    error_message = "API destination name must be <prefix>cs-rt-ingest<suffix>"
  }
  assert {
    condition     = aws_cloudwatch_event_api_destination.rt_ro[0].http_method == "POST" && aws_cloudwatch_event_api_destination.rt_ro[0].invocation_rate_limit_per_second == 300
    error_message = "API destination must be POST with rate 300"
  }
  assert {
    condition     = aws_cloudwatch_event_api_destination.rt_ro[0].invocation_endpoint == var.readonly_ingest_endpoint
    error_message = "API destination endpoint must be readonly_ingest_endpoint"
  }
  assert {
    condition     = length(aws_cloudwatch_event_target.rt_ro_webhook) == 4 && length(aws_cloudwatch_event_target.rt_ro_bus) == 0
    error_message = "expected 1 webhook target per rule and 0 bus targets"
  }
  assert {
    condition     = alltrue([for t in aws_cloudwatch_event_target.rt_ro_webhook : t.arn == aws_cloudwatch_event_api_destination.rt_ro[0].arn])
    error_message = "every webhook target arn must be the (single) API destination"
  }
  assert {
    condition     = aws_cloudwatch_event_target.rt_ro_webhook[0].http_target[0].header_parameters["x-cs-cid"] == var.falcon_cid
    error_message = "webhook target must send x-cs-cid"
  }
  assert {
    condition     = aws_cloudwatch_event_target.rt_ro_webhook[0].http_target[0].header_parameters["x-cs-account"] == "123456789012"
    error_message = "webhook target must send x-cs-account"
  }
  assert {
    condition     = length(aws_iam_role_policy.invoke_api_destination) == 1
    error_message = "primary region must create the invoke policy"
  }
  assert {
    condition = jsondecode(aws_iam_role_policy.invoke_api_destination[0].policy).Statement[0].Action == "events:InvokeApiDestination" && (
      jsondecode(aws_iam_role_policy.invoke_api_destination[0].policy).Statement[0].Resource == "arn:aws:events:*:123456789012:api-destination/pre-cs-rt-*"
    )
    error_message = "invoke policy must allow events:InvokeApiDestination on the cs-rt-* API destinations"
  }
}

run "webhook_secondary_region_has_no_invoke_policy" {
  command = apply

  module {
    source = "./modules/realtime-visibility"
  }

  variables {
    region                   = "us-west-2"
    is_primary_region        = false
    ingest_readonly_events   = true
    readonly_delivery_method = "webhook"
    readonly_ingest_endpoint = "https://ingest.example.com/v1/aws/cloudtrail"
    readonly_ingest_token    = "v1.token"
    falcon_cid               = "0123456789abcdef0123456789abcdef"
  }

  assert {
    condition     = length(aws_cloudwatch_event_target.rt_ro_webhook) == 4
    error_message = "secondary region must still get the webhook targets"
  }
  assert {
    condition     = length(aws_iam_role_policy.invoke_api_destination) == 0
    error_message = "the invoke policy is on the global role: only the primary region creates it"
  }
}

run "webhook_without_endpoint_fails" {
  command = plan

  module {
    source = "./modules/realtime-visibility"
  }

  variables {
    ingest_readonly_events   = true
    readonly_delivery_method = "webhook"
    readonly_ingest_endpoint = ""
    readonly_ingest_token    = "v1.token"
    falcon_cid               = "0123456789abcdef0123456789abcdef"
  }

  expect_failures = [
    aws_cloudwatch_event_api_destination.rt_ro,
  ]
}

run "webhook_without_token_fails" {
  command = plan

  module {
    source = "./modules/realtime-visibility"
  }

  variables {
    ingest_readonly_events   = true
    readonly_delivery_method = "webhook"
    readonly_ingest_endpoint = "https://ingest.example.com/v1/aws/cloudtrail"
    readonly_ingest_token    = ""
    falcon_cid               = "0123456789abcdef0123456789abcdef"
  }

  expect_failures = [
    aws_cloudwatch_event_connection.rt_ro,
  ]
}

run "webhook_without_cid_fails" {
  command = plan

  module {
    source = "./modules/realtime-visibility"
  }

  variables {
    ingest_readonly_events   = true
    readonly_delivery_method = "webhook"
    readonly_ingest_endpoint = "https://ingest.example.com/v1/aws/cloudtrail"
    readonly_ingest_token    = "v1.token"
    falcon_cid               = ""
  }

  expect_failures = [
    aws_cloudwatch_event_api_destination.rt_ro,
  ]
}

run "unknown_delivery_method_fails" {
  command = plan

  module {
    source = "./modules/realtime-visibility"
  }

  variables {
    ingest_readonly_events   = true
    readonly_delivery_method = "sqs"
  }

  expect_failures = [
    var.readonly_delivery_method,
  ]
}

run "s3_log_ingestion_creates_nothing" {
  command = plan

  module {
    source = "./modules/realtime-visibility"
  }

  variables {
    log_ingestion_method   = "s3"
    ingest_readonly_events = true
  }

  assert {
    condition     = length(aws_cloudwatch_event_rule.rt_ro) == 0
    error_message = "S3-method customers already get read-only events: no rt_ro rule"
  }
}

run "gov_commercial_creates_nothing" {
  command = plan

  module {
    source = "./modules/realtime-visibility"
  }

  variables {
    is_gov                 = true
    is_gov_commercial      = true
    ingest_readonly_events = true
  }

  assert {
    condition     = length(aws_cloudwatch_event_rule.rt_ro) == 0
    error_message = "gov-commercial is out of scope for the rt_ro rule"
  }
}

run "root_passes_variables_through" {
  command = plan

  variables {
    enable_realtime_visibility = true
    enable_sensor_management   = false
    current_account_id         = "123456789012"
    external_id                = "ext"
    intermediate_role_arn      = "arn:aws:iam::222222222222:role/intermediate"
    iam_role_name              = "reader"
    ingest_readonly_events     = true
    readonly_delivery_method   = "bus"
  }

  assert {
    condition     = module.realtime_visibility[0].rt_readonly_rule_name == "pre-cs-rt-ro-cloudtrail-suf"
    error_message = "root module must pass ingest_readonly_events to realtime_visibility"
  }
}
