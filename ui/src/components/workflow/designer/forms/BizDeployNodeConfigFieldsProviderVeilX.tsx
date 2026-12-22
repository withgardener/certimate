import { getI18n, useTranslation } from "react-i18next";
import { Form, Input, Switch } from "antd";
import { createSchemaFieldRule } from "antd-zod";
import { z } from "zod";

import { useFormNestedFieldsContext } from "./_context";

// VeilX 站点 ID 分隔符：分号、逗号、顿号或空白字符
const SITE_ID_SEPARATOR_PATTERN = /[,;、\s]+/;
const SITE_ID_SEGMENT_PATTERN = /^\d+$/;

const BizDeployNodeConfigFieldsProviderVeilX = () => {
  const { i18n, t } = useTranslation();

  const { parentNamePath } = useFormNestedFieldsContext();
  const formSchema = z.object({
    [parentNamePath]: getSchema({ i18n }),
  });
  const formRule = createSchemaFieldRule(formSchema);
  const initialValues = getInitialValues();

  return (
    <>
      <Form.Item
        name={[parentNamePath, "siteId"]}
        initialValue={initialValues.siteId}
        label={t("workflow_node.deploy.form.veilx_site_id.label")}
        extra={t("workflow_node.deploy.form.veilx_site_id.help")}
        rules={[formRule]}
        tooltip={<span dangerouslySetInnerHTML={{ __html: t("workflow_node.deploy.form.veilx_site_id.tooltip") }}></span>}
      >
        <Input allowClear placeholder={t("workflow_node.deploy.form.veilx_site_id.placeholder")} />
      </Form.Item>

      <Form.Item
        name={[parentNamePath, "domainNames"]}
        initialValue={initialValues.domainNames}
        label={t("workflow_node.deploy.form.veilx_domain_names.label")}
        extra={t("workflow_node.deploy.form.veilx_domain_names.help")}
        rules={[formRule]}
        tooltip={<span dangerouslySetInnerHTML={{ __html: t("workflow_node.deploy.form.veilx_domain_names.tooltip") }}></span>}
      >
        <Input allowClear placeholder={t("workflow_node.deploy.form.veilx_domain_names.placeholder")} />
      </Form.Item>

      <Form.Item
        name={[parentNamePath, "certificateName"]}
        initialValue={initialValues.certificateName}
        label={t("workflow_node.deploy.form.veilx_certificate_name.label")}
        extra={t("workflow_node.deploy.form.veilx_certificate_name.help")}
        rules={[formRule]}
      >
        <Input allowClear placeholder={t("workflow_node.deploy.form.veilx_certificate_name.placeholder")} />
      </Form.Item>

      <Form.Item
        name={[parentNamePath, "deleteOldCertificate"]}
        initialValue={initialValues.deleteOldCertificate}
        label={t("workflow_node.deploy.form.veilx_delete_old_certificate.label")}
        extra={t("workflow_node.deploy.form.veilx_delete_old_certificate.help")}
        rules={[formRule]}
      >
        <Switch
          checkedChildren={t("workflow_node.deploy.form.veilx_delete_old_certificate.switch.on")}
          unCheckedChildren={t("workflow_node.deploy.form.veilx_delete_old_certificate.switch.off")}
        />
      </Form.Item>
    </>
  );
};

// 检查站点 ID 列表：非空，且每个片段都是正整数
const isSiteIdListValid = (value: string): boolean => {
  const segments = value.split(SITE_ID_SEPARATOR_PATTERN).filter((s) => s.length > 0);
  if (segments.length === 0) return false;
  return segments.every((s) => SITE_ID_SEGMENT_PATTERN.test(s) && Number(s) > 0);
};

const getInitialValues = (): Nullish<z.infer<ReturnType<typeof getSchema>>> => {
  return {
    siteId: "",
    domainNames: "",
    certificateName: "",
    deleteOldCertificate: false,
  };
};

const getSchema = ({ i18n = getI18n() }: { i18n?: ReturnType<typeof getI18n> }) => {
  const { t } = i18n;

  return z
    .object({
      // 老配置里 siteId 存的是 number，现在表单里是支持多值的字符串，两者都要能通过
      siteId: z.union([z.string(), z.number()]).nullish(),
      domainNames: z.string().nullish(),
      certificateName: z.string().nullish(),
      deleteOldCertificate: z.boolean().nullish(),
    })
    .superRefine((values, ctx) => {
      const scSiteId = z.string().refine((v) => isSiteIdListValid(v), t("workflow_node.deploy.form.veilx_site_id.placeholder"));
      const spSiteId = scSiteId.safeParse(values.siteId == null ? "" : String(values.siteId));
      if (!spSiteId.success) {
        ctx.addIssue({
          code: "custom",
          message: z.treeifyError(spSiteId.error).errors.join(),
          path: ["siteId"],
        });
      }
    });
};

const _default = Object.assign(BizDeployNodeConfigFieldsProviderVeilX, {
  getInitialValues,
  getSchema,
});

export default _default;
