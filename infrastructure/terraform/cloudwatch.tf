resource "aws_cloudwatch_log_group" "backend" {
  name              = "/zerovault/${var.environment}/backend"
  retention_in_days = 30
}

resource "aws_cloudwatch_metric_alarm" "alb_5xx" {
  alarm_name          = "zerovault-${var.environment}-alb-5xx-high"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 2
  metric_name         = "HTTPCode_ELB_5XX_Count"
  namespace           = "AWS/ApplicationELB"
  period              = 60
  statistic           = "Sum"
  threshold           = 10
  alarm_description   = "Triggers if ALB returns >10 5XX errors over 2 consecutive minutes"

  dimensions = {
    LoadBalancer = aws_lb.app.arn_suffix
  }
}
