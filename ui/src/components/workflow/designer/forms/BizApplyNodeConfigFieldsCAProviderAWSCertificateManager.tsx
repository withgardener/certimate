import { getI18n, useTranslation } from "react-i18next";
import { AutoComplete, Form } from "antd";
import { createSchemaFieldRule } from "antd-zod";
import { z } from "zod";

import { matchSearchOption } from "@/utils/search";

import { useFormNestedFieldsContext } from "./_context";

// AWS Certificate Manager 常用服务区域，仅作为输入建议，允许手动输入其它区域
const AWS_REGIONS = [
  "us-east-1",
  "us-east-2",
  "us-west-1",
  "us-west-2",
  "ca-central-1",
  "eu-west-1",
  "eu-central-1",
  "eu-north-1",
  "ap-south-1",
  "ap-northeast-1",
  "ap-northeast-2",
  "ap-southeast-1",
  "ap-southeast-2",
  "ap-east-1",
  "sa-east-1",
  "cn-north-1",
  "cn-northwest-1",
];

const BizApplyNodeConfigFieldsCAProviderAWSCertificateManager = () => {
  const { i18n, t } = useTranslation();

  const { parentNamePath } = useFormNestedFieldsContext();
  const formSchema = z.object({
    [parentNamePath]: getSchema({ i18n }),
  });
  const formRule = createSchemaFieldRule(formSchema);

  return (
    <>
      <Form.Item
        name={[parentNamePath, "region"]}
        label={t("workflow_node.apply.form.ca_provider_aws_acm_region.label")}
        extra={t("workflow_node.apply.form.ca_provider_aws_acm_region.help")}
        rules={[formRule]}
        tooltip={<span dangerouslySetInnerHTML={{ __html: t("workflow_node.apply.form.ca_provider_aws_acm_region.tooltip") }}></span>}
      >
        <AutoComplete
          allowClear
          options={AWS_REGIONS.map((region) => ({ label: region, value: region }))}
          placeholder={t("workflow_node.apply.form.ca_provider_aws_acm_region.placeholder")}
          showSearch={{
            filterOption: (inputValue, option) => matchSearchOption(inputValue, option!),
          }}
        />
      </Form.Item>
    </>
  );
};

const getSchema = ({ i18n = getI18n() }: { i18n?: ReturnType<typeof getI18n> }) => {
  const { t: _ } = i18n;

  return z.object({
    region: z.string().nonempty(),
  });
};

export default BizApplyNodeConfigFieldsCAProviderAWSCertificateManager;
