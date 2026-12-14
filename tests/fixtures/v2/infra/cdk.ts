import * as cdk from "aws-cdk-lib";
import { Bucket } from "aws-cdk-lib/aws-s3";
export class Stack extends cdk.Stack {
  constructor(scope: cdk.App, id: string) {
    super(scope, id);
    const b = new Bucket(this, "AssetsBucket");
    new cdk.CfnOutput(this, "BucketName", { value: b.bucketName });
  }
}
