import { getI18n, useTranslation } from "react-i18next";
import { Form, Input, Switch } from "antd";
import { createSchemaFieldRule } from "antd-zod";
import { z } from "zod";

import { useFormNestedFieldsContext } from "./_context";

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
        rules={[formRule]}
        tooltip={<span dangerouslySetInnerHTML={{ __html: t("workflow_node.deploy.form.veilx_site_id.tooltip") }}></span>}
      >
        <Input type="number" placeholder={t("workflow_node.deploy.form.veilx_site_id.placeholder")} />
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

const getInitialValues = (): Nullish<z.infer<ReturnType<typeof getSchema>>> => {
  return {
    domainNames: "",
    certificateName: "",
    deleteOldCertificate: false,
  };
};

const getSchema = ({ i18n = getI18n() }: { i18n?: ReturnType<typeof getI18n> }) => {
  const { t } = i18n;

  return z
    .object({
      siteId: z.union([z.string(), z.int().positive()]).nullish(),
      domainNames: z.string().nullish(),
      certificateName: z.string().nullish(),
      deleteOldCertificate: z.boolean().nullish(),
    })
    .superRefine((values, ctx) => {
      const scSiteId = z.coerce.number().int().positive();
      const spSiteId = scSiteId.safeParse(values.siteId);
      if (!spSiteId.success) {
        ctx.addIssue({
          code: "custom",
          message: t("workflow_node.deploy.form.veilx_site_id.placeholder"),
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
